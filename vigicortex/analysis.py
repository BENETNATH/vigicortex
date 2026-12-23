"""Turns pushed state and CVE matches into findings (deterministic)."""

from __future__ import annotations

import json
import time

from . import findings as fnd
from .cve import store
from .cve.store import SEV_RANK
from .security import clean_text

_LOOPBACK = ("127.", "::1", "[::1]", "localhost")


def _newer_kernel_installed(conn, hid: int, pkg: str, fixed: str | None) -> str | None:
    """For the RUNNING kernel image: the version of another installed kernel image that already
    has the fix (the host only needs to reboot into it), else None."""
    if not (fixed and pkg.startswith("linux-image-")):
        return None
    from .cve.versions import vercmp

    best = None
    for (v,) in conn.execute(
        "SELECT version FROM packages WHERE host_id=? AND name LIKE 'linux-image-%' "
        "AND name<>? AND name NOT LIKE '%-dbg'",
        (hid, pkg),
    ):
        if vercmp(v, fixed) >= 0 and (best is None or vercmp(v, best) > 0):
            best = v
    return best


# End of free security support (Debian: end of LTS; Ubuntu: end of standard support, ESM aside).
# Public facts, overridable with VC_EOL_DATES=codename=YYYY-MM-DD,... (e.g. Extended LTS, Ubuntu Pro).
EOL_DATES = {
    "buster": "2024-06-30",
    "bullseye": "2026-08-31",
    "bookworm": "2028-06-30",
    "trixie": "2030-06-30",
    "focal": "2025-05-31",
    "jammy": "2027-05-31",
    "noble": "2029-05-31",
    "resolute": "2031-05-31",
}
EOL_WARN_DAYS = 180


def eol_date(codename: str, overrides: dict | None = None) -> str:
    return (overrides or {}).get(codename) or EOL_DATES.get(codename, "")


def _eol_finding(conn, host, now: float, overrides: dict | None) -> str | None:
    code = (host["os_codename"] or "").lower()
    end = eol_date(code, overrides)
    if not end:
        return None
    try:
        end_ts = time.mktime(time.strptime(end + " 23:59:59", "%Y-%m-%d %H:%M:%S"))
    except ValueError:
        return None
    name = host["os_pretty"] or code
    if now > end_ts:
        sev, title = "medium", f"{name}: no more security updates since {end}"
    elif now > end_ts - EOL_WARN_DAYS * 86400:
        sev, title = "low", f"{name}: security updates end on {end}"
    else:
        return None
    fnd.upsert(
        conn,
        host["id"],
        "coverage",
        "coverage:eol",
        sev,
        title,
        {
            "codename": code,
            "end_of_security_support": end,
            "action": "upgrade to the next release (or extended paid support)",
        },
        now,
    )
    return "coverage:eol"


_CONTAINER_VERSION = "coverage:container-version-unknown"


def sync_cve_findings(
    conn, host, status: str, now: float, eol_overrides: dict | None = None
) -> None:
    """One finding per package with apt-fixable CVEs, plus one aggregate for
    medium/high CVEs that currently have no fix, plus a coverage notice when
    the host cannot be matched (never silently "clean")."""
    hid = host["id"]
    active: set[str] = set()
    rows = conn.execute("SELECT * FROM cve_matches WHERE host_id=?", (hid,)).fetchall()
    by_pkg: dict[str, list] = {}
    nofix: list = []
    for r in rows:
        if r["classification"] == "update-available":
            by_pkg.setdefault(r["package"], []).append(r)
        else:
            nofix.append(r)
    for pkg, items in by_pkg.items():
        items.sort(key=lambda r: -SEV_RANK.get(r["severity"], 0))
        top = items[0]["severity"] or "low"
        sev = top if top in ("low", "medium", "high", "critical") else "low"
        key = f"cve:{pkg}"
        active.add(key)
        fixed = max((r["fixed"] for r in items if r["fixed"]), default=None)
        booted = _newer_kernel_installed(conn, hid, pkg, fixed)
        title = (
            f"{pkg}: {len(items)} CVE fixed by rebooting (kernel {booted} is installed, not running)"
            if booted
            else f"{pkg}: {len(items)} CVE fixable by upgrading to {fixed or 'latest'}"
        )
        fnd.upsert(
            conn,
            hid,
            "cve",
            key,
            sev,
            title,
            {
                "package": pkg,
                "installed": items[0]["installed"],
                "fixed": fixed,
                "action": "reboot" if booted else "upgrade",
                "cves": [
                    {"id": r["cve"], "severity": r["severity"]} for r in items[:30]
                ],
                "total": len(items),
            },
            now,
        )
    if nofix:
        top = max(SEV_RANK.get(r["severity"], 0) for r in nofix)
        sev = "medium" if top >= 3 else "low"
        key = "cve:nofix"
        active.add(key)
        fnd.upsert(
            conn,
            hid,
            "cve",
            key,
            sev,
            f"{len(nofix)} medium/high CVE(s) without an available fix",
            {
                "cves": [
                    {
                        "id": r["cve"],
                        "package": r["package"],
                        "severity": r["severity"],
                        "state": r["classification"],
                    }
                    for r in nofix[:30]
                ],
                "total": len(nofix),
            },
            now,
        )
    fnd.resolve_absent(conn, hid, "cve", active, now)
    # coverage
    cov: set[str] = set()
    if status == "unsupported":
        cov.add("coverage:unsupported")
        fnd.upsert(
            conn,
            hid,
            "coverage",
            "coverage:unsupported",
            "low",
            f"CVE coverage unavailable: unsupported OS ({host['os_pretty'] or host['os_id']})",
            {"os": host["os_pretty"]},
            now,
        )
    elif status == "no-feed":
        cov.add("coverage:no-feed")
        fnd.upsert(
            conn,
            hid,
            "coverage",
            "coverage:no-feed",
            "low",
            "CVE coverage unavailable: vulnerability feed not loaded yet for this release",
            {},
            now,
        )
    eol = _eol_finding(conn, host, now, eol_overrides)
    if eol:
        cov.add(eol)
    # _CONTAINER_VERSION is never closed here: its lifecycle belongs to container_version_findings
    fnd.resolve_absent(conn, hid, "coverage", cov | {_CONTAINER_VERSION}, now)


def collection_findings(conn, hid: int, col, now: float) -> None:
    """Logs that are NOT collected (kind 'collection', close by themselves): a container or an
    application log the agent cannot read looks exactly like a quiet one otherwise."""
    active: set[str] = set()
    if col is not None:
        if col.docker in ("error", "rootless", "no-socket"):
            active.add("collection:docker")
            title = {
                "error": "Container logs: the agent cannot use Docker",
                "rootless": "Container logs: Docker runs rootless",
                "no-socket": "Container logs: Docker socket not found",
            }[col.docker]
            fnd.upsert(
                conn,
                hid,
                "collection",
                "collection:docker",
                "low",
                title,
                {
                    "untrusted_detail": col.docker_detail,
                    "containers_seen": col.containers,
                },
                now,
            )
        if col.journal == "unavailable":
            active.add("collection:journal")
            fnd.upsert(
                conn,
                hid,
                "collection",
                "collection:journal",
                "low",
                "System journal not readable by the agent (classic log files used instead)",
                {"untrusted_files": col.syslog_files},
                now,
            )
        for s in col.sources:
            if s.state in ("unreadable", "invalid", "unavailable"):
                key = f"collection:source:{s.name}"
                active.add(key)
                fnd.upsert(
                    conn,
                    hid,
                    "collection",
                    key,
                    "low",
                    f"Log source '{s.name}' not collected: {s.state}",
                    {
                        "source": s.name,
                        "type": s.type,
                        "untrusted_target": s.target,
                        "state": s.state,
                    },
                    now,
                )
    fnd.resolve_absent(conn, hid, "collection", active, now)


def health_findings(conn, host, report, previous_ports: list, now: float) -> None:
    hid = host["id"]
    active: set[str] = set()
    for d in report.disks:
        if d.used_pct >= 90:
            key = f"health:disk:{d.mount}"
            active.add(key)
            fnd.upsert(
                conn,
                hid,
                "health",
                key,
                "high" if d.used_pct >= 95 else "medium",
                f"Disk {d.mount} at {d.used_pct:.0f}%",
                {"mount": d.mount, "avail_mb": d.avail_mb},
                now,
            )
    m = report.metrics
    if m and m.mem_pct is not None and m.mem_pct >= 97:
        active.add("health:memory")
        fnd.upsert(
            conn,
            hid,
            "health",
            "health:memory",
            "low",
            f"Memory at {m.mem_pct:.0f}%",
            {},
            now,
        )
    if m and m.load5 is not None and m.cpu_count and m.load5 > 4 * m.cpu_count:
        active.add("health:load")
        fnd.upsert(
            conn,
            hid,
            "health",
            "health:load",
            "low",
            f"Load {m.load5:.1f} on {m.cpu_count} CPU",
            {},
            now,
        )
    if report.os.reboot_required:
        active.add("health:reboot")
        fnd.upsert(
            conn, hid, "health", "health:reboot", "info", "Reboot required", {}, now
        )
    for c in report.containers:
        if c.state == "restarting" or c.restarts >= 5:
            key = f"health:container:{c.name}"
            active.add(key)
            fnd.upsert(
                conn,
                hid,
                "health",
                key,
                "medium",
                f"Container {c.name} unstable (state={c.state}, restarts={c.restarts})",
                {"image": c.image},
                now,
            )
        elif c.health == "unhealthy":
            key = f"health:container:{c.name}"
            active.add(key)
            fnd.upsert(
                conn,
                hid,
                "health",
                key,
                "low",
                f"Container {c.name} unhealthy",
                {"image": c.image},
                now,
            )
    fnd.resolve_absent(conn, hid, "health", active, now)

    # new listening sockets reachable from outside the host
    prev = {(p["proto"], p["port"]) for p in previous_ports}
    cur_pub = {
        (p.proto, p.port): p for p in report.ports if not p.addr.startswith(_LOOPBACK)
    }
    pactive: set[str] = set()
    if prev:  # first report is the baseline
        for (proto, port), p in cur_pub.items():
            if (proto, port) not in prev:
                key = f"ports:new:{proto}:{port}"
                pactive.add(key)
                fnd.upsert(
                    conn,
                    hid,
                    "ports",
                    key,
                    "low",
                    f"New listening port {port}/{proto} ({p.proc or 'unknown process'})",
                    {"addr": p.addr, "proc": p.proc},
                    now,
                )
    # keep still-open ones alive while the port stays open
    for r in conn.execute(
        "SELECT key FROM findings WHERE host_id=? AND kind='ports' AND status IN ('open','acked')",
        (hid,),
    ):
        parts = r["key"].split(":")
        if len(parts) == 4 and (parts[2], int(parts[3])) in cur_pub:
            pactive.add(r["key"])
    fnd.resolve_absent(conn, hid, "ports", pactive, now)

    hy: set[str] = set()
    for code in report.hygiene:
        key = f"hygiene:{code[:60]}"
        hy.add(key)
        fnd.upsert(
            conn,
            hid,
            "hygiene",
            key,
            "low",
            f"Client hygiene issue: {code}",
            {"code": code},
            now,
        )
    fnd.resolve_absent(conn, hid, "hygiene", hy, now)


def container_version_findings(conn, hid: int, report, now: float) -> None:
    """Containers whose image version cannot be determined (no OCI version label, tag not
    numeric). VigiCortex does not match container images against vulnerability feeds; it shows
    their versions so that you (or your agent) can check them. This finding says which ones the
    fleet view cannot show. Owns this finding's whole lifecycle: sync_cve_findings always keeps
    the key alive, so whatever decides here is final until the next report."""
    # resolve_absent is per-kind: the other coverage keys (unsupported, no-feed, eol) belong
    # to sync_cve_findings, so whatever is already open stays in the set to be left alone.
    active = {
        r["key"]
        for r in conn.execute(
            "SELECT key FROM findings WHERE host_id=? AND kind='coverage' AND status IN ('open','acked')",
            (hid,),
        )
    }
    active.discard(_CONTAINER_VERSION)
    col = report.collection
    if col is not None and col.docker == "ok":
        unknown = [clean_text(c.name, 64) for c in report.containers if not c.version]
        if unknown:
            fnd.upsert(
                conn,
                hid,
                "coverage",
                _CONTAINER_VERSION,
                "low",
                f"Container version unknown for {len(unknown)} image(s): add an OCI version label "
                "or a version tag to see what runs",
                {"containers": unknown, "count": len(unknown)},
                now,
            )
            active.add(_CONTAINER_VERSION)
    fnd.resolve_absent(conn, hid, "coverage", active, now)


def stale_hosts(conn, stale_after_min: int, now: float) -> None:
    """Silent hosts. A host that stops pushing is either down or compromised
    in a way that silences its agent; both deserve a finding."""
    active: dict[int, set[str]] = {}
    for h in conn.execute(
        "SELECT id, name, last_seen FROM hosts WHERE status='active'"
    ):
        if h["last_seen"] is None:
            continue
        age_min = (now - h["last_seen"]) / 60
        if age_min > stale_after_min:
            sev = "high" if age_min > 24 * 60 else "medium"
            fnd.upsert(
                conn,
                h["id"],
                "host",
                "host:silent",
                sev,
                f"No report for {int(age_min)} min",
                {"last_seen": h["last_seen"]},
                now,
            )
            active.setdefault(h["id"], set()).add("host:silent")
    for h in conn.execute("SELECT id FROM hosts WHERE status='active'"):
        fnd.resolve_absent(conn, h["id"], "host", active.get(h["id"], set()), now)


def evaluate_watches(conn, debian_suites, ubuntu_codenames, now: float) -> list[dict]:
    """Re-run every enabled standing query; findings follow the result."""
    out = []
    for w in conn.execute("SELECT * FROM watches WHERE enabled=1").fetchall():
        exposed: dict[str, dict] = {}
        summary: dict
        try:
            if w["kind"] == "cve":
                res = store.who_is_affected(
                    conn, w["target"], debian_suites, ubuntu_codenames
                )
                for h in res["hosts"]:
                    if h["state"] in ("affected", "exposed-nofix"):
                        exposed[h["host"]] = h
                summary = {"known": res["known"], "counts": res["counts"]}
            else:
                res = store.package_query(conn, w["target"])
                for d in res["details"]:
                    if d["matches"]:
                        exposed[d["host"]] = d
                summary = {"hosts_checked": res["hosts_checked"]}
        except ValueError as e:
            summary = {"error": str(e)}
        hosts = {
            r["name"]: r["id"]
            for r in conn.execute("SELECT id, name FROM hosts WHERE status='active'")
        }
        keys_by_host: dict[int, set[str]] = {}
        for name, h in exposed.items():
            hid = hosts[name]
            key = f"watch:{w['id']}"
            keys_by_host.setdefault(hid, set()).add(key)
            detail = {
                k: h.get(k)
                for k in ("package", "installed", "fixed", "version", "state")
                if h.get(k)
            }
            fnd.upsert(
                conn,
                hid,
                "watch",
                key,
                w["severity"],
                f"{w['name']}: exposed ({detail.get('package', '')} "
                f"{detail.get('installed') or detail.get('version', '')})".replace(
                    "( ", "("
                ),
                {"watch": w["name"], "target": w["target"], **detail},
                now,
            )
        for hid in hosts.values():
            # resolve only this watch's findings, leave other watches alone
            rows = conn.execute(
                "SELECT id FROM findings WHERE host_id=? AND key=? AND status IN ('open','acked')",
                (hid, f"watch:{w['id']}"),
            ).fetchall()
            if rows and f"watch:{w['id']}" not in keys_by_host.get(hid, set()):
                conn.execute(
                    "UPDATE findings SET status='resolved', resolved_at=? WHERE id=?",
                    (now, rows[0]["id"]),
                )
        summary["exposed"] = sorted(exposed)
        conn.execute(
            "UPDATE watches SET last_run=?, last_result=? WHERE id=?",
            (now, json.dumps(summary), w["id"]),
        )
        out.append({"watch": w["name"], **summary})
    return out
