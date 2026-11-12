"""Watchtower digest engine (aggregation sensor).

Reads the per-host digested data (os inventory / vulns / state — each a
`.latest.json` file under <data_dir>/<host>/) and produces:
  - a unified report (per host: inventory + risks + service state),
  - a diff vs the previous report (new/gone risks, state changes, hosts),
  - a human-readable summary (for the actor/Hermes to phrase alerts).

The digest is a *capteur*: it produces facts. The actor (Hermes) interprets
and alerts. Pure stdlib — runs anywhere with python3.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime, timezone

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 9}


def severity_of(cvss) -> str:
    try:
        c = float(cvss)
    except (TypeError, ValueError):
        return "unknown"
    if c >= 9.0:
        return "critical"
    if c >= 7.0:
        return "high"
    if c >= 4.0:
        return "medium"
    return "low"


def _read_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def build_report(data_dir: str) -> dict:
    hosts: dict[str, dict] = {}
    for name in sorted(os.listdir(data_dir)):
        host_dir = os.path.join(data_dir, name)
        if not os.path.isdir(host_dir) or name.startswith("_"):
            continue
        inv = _read_json(os.path.join(host_dir, "os.latest.json"))
        vuls = _read_json(os.path.join(host_dir, "vuls.latest.json"))
        state = _read_json(os.path.join(host_dir, "state.latest.json"))
        if inv is None and vuls is None and state is None:
            continue

        os_info = (inv or {}).get("os", {})
        inv_services = (inv or {}).get("services", [])
        containers = (inv or {}).get("containers", [])
        logs = (inv or {}).get("logs", [])

        raw_vulns = (vuls or {}).get("vulns", []) if isinstance(vuls, dict) else []
        vulns = []
        for v in raw_vulns:
            sev = v.get("severity") or severity_of(v.get("cvss"))
            vulns.append({
                "id": v.get("id"),
                "cvss": v.get("cvss"),
                "severity": sev,
                "package": v.get("package"),
                "installed": v.get("installed"),
                "fixed": v.get("fixed"),
                "fixedState": v.get("fixedState"),
            })
        risk_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0}
        for v in vulns:
            risk_counts[v["severity"]] = risk_counts.get(v["severity"], 0) + 1

        state_svcs = (state or {}).get("services", []) if isinstance(state, dict) else []
        state_map = {s.get("name"): s for s in state_svcs}
        services, seen = [], set()
        for s in inv_services:
            st = state_map.get(s, {})
            services.append({"name": s, "status": st.get("status", "unknown"),
                             "latency_ms": st.get("latency_ms")})
            seen.add(s)
        for s in state_svcs:
            if s.get("name") not in seen:
                services.append({"name": s.get("name"), "status": s.get("status"),
                                 "latency_ms": s.get("latency_ms")})

        hosts[name] = {"os": os_info, "services": services, "containers": containers,
                       "logs": logs, "vulns": vulns, "risk_counts": risk_counts}
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "hosts": hosts}


def _risk_key(host: str, v: dict):
    return (host, v.get("id"))


def diff_reports(prev: dict | None, curr: dict) -> dict:
    prev_hosts = (prev or {}).get("hosts", {})
    curr_hosts = curr.get("hosts", {})
    new_hosts = sorted(set(curr_hosts) - set(prev_hosts))
    gone_hosts = sorted(set(prev_hosts) - set(curr_hosts))

    prev_risks = {_risk_key(h, v): v for h, d in prev_hosts.items() for v in d.get("vulns", [])}
    curr_risks = {_risk_key(h, v): v for h, d in curr_hosts.items() for v in d.get("vulns", [])}
    new_risks = [{"host": h, **v} for (h, v) in ((h, v) for h, d in curr_hosts.items() for v in d.get("vulns", []))
                 if _risk_key(h, v) not in prev_risks]
    gone_risks = [{"host": h, "id": v.get("id")} for (h, v) in ((h, v) for h, d in prev_hosts.items() for v in d.get("vulns", []))
                  if _risk_key(h, v) not in curr_risks]

    state_changes = []
    for h in sorted(set(prev_hosts) & set(curr_hosts)):
        p = {s["name"]: s.get("status") for s in prev_hosts[h].get("services", [])}
        c = {s["name"]: s.get("status") for s in curr_hosts[h].get("services", [])}
        for nm in sorted(set(p) | set(c)):
            if p.get(nm) != c.get(nm) and p.get(nm) is not None and c.get(nm) is not None:
                state_changes.append({"host": h, "service": nm, "from": p.get(nm), "to": c.get(nm)})

    crit_high = [r for r in new_risks if r.get("severity") in ("critical", "high")]
    return {
        "new_hosts": new_hosts,
        "gone_hosts": gone_hosts,
        "new_risks": sorted(new_risks, key=lambda r: (SEV_ORDER.get(r.get("severity", "unknown"), 9), r.get("host", ""), r.get("id", ""))),
        "gone_risks": gone_risks,
        "state_changes": state_changes,
        "new_critical_high": len(crit_high),
        "new_down": sum(1 for c in state_changes if c.get("to") == "down"),
    }


def render_summary(report: dict, diff: dict | None) -> str:
    lines = [f"{len(report.get('hosts', {}))} host(s) monitored."]
    if diff:
        if diff["new_hosts"]:
            lines.append(f"+{len(diff['new_hosts'])} new host(s): {', '.join(diff['new_hosts'])}")
        if diff["new_risks"]:
            lines.append(f"{len(diff['new_risks'])} new risk(s) ({diff['new_critical_high']} critical/high).")
            for r in diff["new_risks"][:5]:
                lines.append(f"  [{r.get('severity')}] {r.get('host')}: {r.get('id')} "
                             f"({r.get('package')} {r.get('installed')} → fix {r.get('fixed')})")
        for c in diff["state_changes"]:
            lines.append(f"  state: {c['host']}:{c['service']} {c['from']} → {c['to']}")
        if not diff["new_risks"] and not diff["state_changes"] and not diff["new_hosts"] and not diff["gone_hosts"]:
            lines.append("no change since last report.")
    else:
        for h, d in report.get("hosts", {}).items():
            ch = [v for v in d.get("vulns", []) if v.get("severity") in ("critical", "high")]
            if ch:
                lines.append(f"{h}: {len(ch)} critical/high risk(s) (baseline).")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_run = sub.add_parser("run", help="build report, diff vs last, print JSON, store last")
    p_run.add_argument("--data-dir", required=True)
    args = ap.parse_args(argv)
    if args.cmd == "run":
        dd = args.data_dir
        curr = build_report(dd)
        last_path = os.path.join(dd, "_last_report.json")
        prev = _read_json(last_path)
        diff = diff_reports(prev, curr) if prev else None
        out = {"first_run": prev is None, "report": curr, "diff": diff,
               "summary": render_summary(curr, diff)}
        print(json.dumps(out, indent=2))
        with open(last_path, "w") as f:
            json.dump(curr, f)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
