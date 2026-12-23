"""Deterministic digest: always produced, never depends on an LLM."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from . import findings as fnd


def build(conn, settings, now: float | None = None) -> tuple[str, str]:
    now = now if now is not None else time.time()
    day = now - 86400
    hosts = conn.execute("SELECT * FROM hosts WHERE status='active'").fetchall()
    silent = [
        h
        for h in hosts
        if h["last_seen"] and (now - h["last_seen"]) / 60 > settings.stale_after_min
    ]
    sev = fnd.summary(conn)
    title = f"VigiCortex digest {datetime.fromtimestamp(now, timezone.utc):%Y-%m-%d}"
    lines = [
        f"# {title}",
        "",
        f"Fleet: {len(hosts)} active host(s), {len(silent)} silent.",
        "Open findings: "
        + ", ".join(f"{k} {v}" for k, v in reversed(list(sev.items()))),
        "",
    ]
    top = fnd.list_findings(conn, status="open", min_severity="medium", limit=15)
    if top:
        lines.append("## Needs attention")
        for f in top:
            lines.append(f"- [{f['severity']}] {f['host'] or 'hub'} — {f['title']}")
        lines.append("")
    new = conn.execute(
        "SELECT f.*, h.name AS host FROM findings f LEFT JOIN hosts h ON h.id=f.host_id "
        "WHERE f.first_seen>=? ORDER BY f.id DESC LIMIT 20",
        (day,),
    ).fetchall()
    if new:
        lines.append(
            f"## New in the last 24h ({len(new)}{'+' if len(new) == 20 else ''})"
        )
        for f in new:
            lines.append(f"- [{f['severity']}] {f['host'] or 'hub'} — {f['title']}")
        lines.append("")
    resolved = conn.execute(
        "SELECT COUNT(*) FROM findings WHERE resolved_at>=?", (day,)
    ).fetchone()[0]
    lines.append(f"Resolved in the last 24h: {resolved}")
    pend = conn.execute(
        "SELECT h.name, COUNT(DISTINCT m.package) pk FROM cve_matches m JOIN hosts h ON h.id=m.host_id "
        "WHERE m.classification='update-available' AND h.status='active' GROUP BY h.id ORDER BY pk DESC"
    ).fetchall()
    if pend:
        lines += ["", "## Pending security updates (packages with fixable CVEs)"]
        lines += [f"- {r['name']}: {r['pk']}" for r in pend[:20]]
    w = conn.execute("SELECT name, last_result FROM watches WHERE enabled=1").fetchall()
    if w:
        lines += ["", "## Watches"]
        for r in w:
            lines.append(f"- {r['name']}: {r['last_result']}")
    feeds = conn.execute(
        "SELECT name, fetched_at, ok FROM feed_meta ORDER BY name"
    ).fetchall()
    if feeds:
        lines += ["", "## Feeds"]
        for r in feeds:
            age = int((now - (r["fetched_at"] or 0)) / 3600)
            lines.append(f"- {r['name']}: {'ok' if r['ok'] else 'FAILED'}, {age}h old")
    return title, "\n".join(lines)
