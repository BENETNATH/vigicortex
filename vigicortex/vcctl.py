"""vcctl: command-line client for the VigiCortex admin API (for you and for your agent).

Environment:  VC_URL (admin listener, https://...), VC_TOKEN (API token vcr_/vca_ ...), VC_CA (optional PEM).
Output is JSON on stdout so any agent (Hermes or other) can parse it.
Scopes: read < agent < admin. An agent token (scope `agent`) can read and post notes/digests but can
never change a finding's severity or status.
"""

from __future__ import annotations

import argparse
import json
import os
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


def _ctx(url: str):
    u = urllib.parse.urlparse(url)
    if u.scheme != "https":
        if u.scheme == "http" and u.hostname in ("127.0.0.1", "::1", "localhost"):
            return None
        raise SystemExit("VC_URL must be https:// (plain http only for loopback)")
    ca = os.environ.get("VC_CA", "")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()


def call(method: str, path: str, body: dict | None = None, params: dict | None = None):
    url = os.environ.get("VC_URL", "").rstrip("/")
    token = os.environ.get("VC_TOKEN", "")
    if not url or not token:
        raise SystemExit("set VC_URL and VC_TOKEN")
    q = {k: v for k, v in (params or {}).items() if v not in (None, "")}
    full = url + path + ("?" + urllib.parse.urlencode(q) if q else "")
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        full,
        data=data,
        method=method,
        headers={
            "Authorization": "Bearer " + token,
            "Content-Type": "application/json",
            "X-VC-CSRF": "1",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_ctx(url)) as r:
            return json.loads(r.read(16 << 20) or b"null")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read(4096)).get("error", "")
        except (ValueError, OSError, AttributeError):
            msg = ""
        raise ApiError(e.code, msg) from None
    except urllib.error.URLError as e:
        raise ApiError(0, f"cannot reach hub: {e.reason}") from None


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="vcctl", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("status", help="hub health and counts")
    sub.add_parser("hosts", help="list hosts")
    p = sub.add_parser("host", help="one host")
    p.add_argument("name")
    p = sub.add_parser("packages", help="installed packages of a host")
    p.add_argument("name")
    p.add_argument("-q", "--query", default="")
    p = sub.add_parser("logs", help="recent reduced log events of a host")
    p.add_argument("name")
    p.add_argument("--hours", type=int, default=24)
    p = sub.add_parser("cve", help="who is exposed to a CVE")
    p.add_argument("cve")
    p = sub.add_parser(
        "pkg", help="who runs a package: 'openssl', 'openssl<3.0.11', 'openssl=3.0.2'"
    )
    p.add_argument("target")
    p = sub.add_parser("findings", help="list findings")
    p.add_argument("--status", default="open")
    p.add_argument("--min-severity", default="")
    p.add_argument("--host", default="")
    p.add_argument("--kind", default="")
    p.add_argument("--limit", type=int, default=200)
    p = sub.add_parser("finding", help="one finding with its details and notes")
    p.add_argument("id", type=int)
    for act in ("ack", "mute", "reopen", "resolve"):
        p = sub.add_parser(act, help=f"{act} a finding (admin)")
        p.add_argument("id", type=int)
        p.add_argument("--note", default="")
        if act == "mute":
            p.add_argument("--hours", type=int, default=24)
    p = sub.add_parser("note", help="add an agent note to a finding (scope agent)")
    p.add_argument("id", type=int)
    p.add_argument("text")
    w = sub.add_parser(
        "watch", help="standing queries re-evaluated every cycle"
    ).add_subparsers(dest="action", required=True)
    w.add_parser("list")
    a = w.add_parser("add")
    a.add_argument("name")
    a.add_argument("kind", choices=["cve", "package"])
    a.add_argument("target")
    a.add_argument(
        "--severity", default="high", choices=["low", "medium", "high", "critical"]
    )
    w.add_parser("del").add_argument("id", type=int)
    d = sub.add_parser("digest", help="digests").add_subparsers(
        dest="action", required=True
    )
    d.add_parser("list")
    g = d.add_parser("show")
    g.add_argument("id", type=int)
    g = d.add_parser("post", help="post an agent digest (body from stdin if -)")
    g.add_argument("title")
    g.add_argument("body", help="text, or - to read stdin")
    g.add_argument("--notify", action="store_true")
    ag = sub.add_parser("agent", help="AI-agent-first alerts").add_subparsers(
        dest="action", required=True
    )
    ag.add_parser(
        "pending",
        help="findings waiting for your analysis, with the hub's raw-send deadline",
    )
    g = ag.add_parser(
        "notify", help="send your analysis; the hub adds the facts and delivers it"
    )
    g.add_argument("title")
    g.add_argument("body", help="text, or - to read stdin")
    g.add_argument(
        "--findings", default="", help="comma-separated finding ids this message covers"
    )
    ag.add_parser("messages", help="recent agent messages and their delivery")
    p = sub.add_parser("enroll-code", help="one-time code to enrol a host (admin)")
    p.add_argument("label", nargs="?", default="")
    p.add_argument("--ttl", type=int, default=15, help="minutes")
    p = sub.add_parser("revoke", help="revoke a host's token (admin)")
    p.add_argument("name")
    return ap


def dispatch(a: argparse.Namespace):
    c = a.cmd
    if c == "status":
        return call("GET", "/api/v1/status")
    if c == "hosts":
        return call("GET", "/api/v1/hosts")
    if c == "host":
        return call("GET", f"/api/v1/hosts/{urllib.parse.quote(a.name)}")
    if c == "packages":
        return call(
            "GET",
            f"/api/v1/hosts/{urllib.parse.quote(a.name)}/packages",
            params={"q": a.query},
        )
    if c == "logs":
        return call(
            "GET",
            f"/api/v1/hosts/{urllib.parse.quote(a.name)}/logs",
            params={"hours": a.hours},
        )
    if c == "cve":
        return call("GET", f"/api/v1/cve/{urllib.parse.quote(a.cve)}")
    if c == "pkg":
        return call("GET", "/api/v1/query/package", params={"target": a.target})
    if c == "findings":
        return call(
            "GET",
            "/api/v1/findings",
            params={
                "status": a.status,
                "min_severity": a.min_severity,
                "host": a.host,
                "kind": a.kind,
                "limit": a.limit,
            },
        )
    if c == "finding":
        return call("GET", f"/api/v1/findings/{a.id}")
    if c in ("ack", "mute", "reopen", "resolve"):
        body = {"note": a.note}
        if c == "mute":
            body["hours"] = a.hours
        return call("POST", f"/api/v1/findings/{a.id}/{c}", body)
    if c == "note":
        return call("POST", f"/api/v1/findings/{a.id}/notes", {"text": a.text})
    if c == "watch":
        if a.action == "list":
            return call("GET", "/api/v1/watches")
        if a.action == "add":
            return call(
                "POST",
                "/api/v1/watches",
                {
                    "name": a.name,
                    "kind": a.kind,
                    "target": a.target,
                    "severity": a.severity,
                },
            )
        return call("DELETE", f"/api/v1/watches/{a.id}")
    if c == "digest":
        if a.action == "list":
            return call("GET", "/api/v1/digests")
        if a.action == "show":
            return call("GET", f"/api/v1/digests/{a.id}")
        body = sys.stdin.read() if a.body == "-" else a.body
        return call(
            "POST",
            "/api/v1/digests",
            {"title": a.title, "body": body, "kind": "agent", "notify": a.notify},
        )
    if c == "agent":
        if a.action == "pending":
            return call("GET", "/api/v1/agent/pending")
        if a.action == "messages":
            return call("GET", "/api/v1/agent/messages")
        ids = [int(x) for x in a.findings.split(",") if x.strip()]
        body = sys.stdin.read() if a.body == "-" else a.body
        return call(
            "POST",
            "/api/v1/agent/notify",
            {"title": a.title, "body": body, "findings": ids},
        )
    if c == "enroll-code":
        return call(
            "POST", "/api/v1/enroll-codes", {"label": a.label, "ttl_minutes": a.ttl}
        )
    if c == "revoke":
        return call("DELETE", f"/api/v1/hosts/{urllib.parse.quote(a.name)}")
    raise SystemExit(2)


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        out = dispatch(args)
    except ApiError as e:
        print(f"vcctl: {e}", file=sys.stderr)
        return 1
    try:
        json.dump(out, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    except BrokenPipeError:  # e.g. `vcctl findings | head`
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
