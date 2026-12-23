"""AI-agent-first alerting: the agent analyses, the hub delivers and guarantees.

With VC_AGENT_ALERTS=1:

1. A finding at or above VC_NOTIFY_MIN_SEVERITY is *held* for a grace period
   (VC_AGENT_GRACE_CRITICAL_MIN for critical, VC_AGENT_GRACE_MIN otherwise).
2. The agent polls `GET /api/v1/agent/pending`, gathers context through the API,
   and posts its analysis with `POST /api/v1/agent/notify`, naming the findings
   it covers.
3. The hub delivers that message on its own channels (ntfy, e-mail, Matrix,
   webhook) and appends a block of facts built from its database: the agent
   cannot remove or rewrite it, and the message priority is the highest severity
   of the covered findings, never a value chosen by the agent.
4. A held finding that no delivered agent message covers by the end of its grace
   period is sent raw by the hub ("no analysis from the agent"). An agent that is
   down, slow or manipulated by hostile log content can therefore delay an alert
   by at most the grace period, and can never silence or downgrade it.
"""

from __future__ import annotations

import json
import time

from . import findings as fnd
from .security import clean_text


def grace_seconds(settings, severity: str) -> int:
    if not settings.agent_alerts:
        return 0
    return 60 * (
        settings.agent_grace_critical_min
        if severity == "critical"
        else settings.agent_grace_min
    )


def held(settings, row, now: float) -> bool:
    """True while a pending finding is still reserved for the agent."""
    since = (
        row["alert_since"]
        if "alert_since" in row.keys() and row["alert_since"]  # noqa: SIM118
        else row["first_seen"]
    )
    return now - since < grace_seconds(settings, row["severity"])


def pending(conn, settings, now: float | None = None) -> list[dict]:
    """Findings waiting for an analysis, with the moment the hub will send them itself."""
    now = now if now is not None else time.time()
    out = []
    for r in fnd.pending_notifications(conn, settings.notify_min_severity):
        since = r["alert_since"] or r["first_seen"]
        out.append(
            {
                "id": r["id"],
                "host": r["host"] or "hub",
                "kind": r["kind"],
                "key": r["key"],
                "severity": r["severity"],
                "title": r["title"],
                "status": r["status"],
                "first_seen": r["first_seen"],
                "alert_since": since,
                "occurrences": r["occurrences"],
                "hub_sends_raw_at": since + grace_seconds(settings, r["severity"]),
                "untrusted_detail": json.loads(r["detail"] or "{}"),
            }
        )
    return out


def heartbeat(conn, now: float | None = None) -> None:
    conn.execute(
        "INSERT INTO kv(key, value) VALUES('agent_last_poll', ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (str(now or time.time()),),
    )


class Refused(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def create_message(
    conn,
    settings,
    author: str,
    title: str,
    body: str,
    finding_ids: list[int],
    now: float | None = None,
) -> dict:
    now = now if now is not None else time.time()
    recent = conn.execute(
        "SELECT COUNT(*) FROM agent_messages WHERE ts>?", (now - 3600,)
    ).fetchone()[0]
    if recent >= settings.agent_max_messages_per_hour:
        raise Refused(429, "too many agent messages in the last hour")
    ids = sorted({int(i) for i in finding_ids})
    snap = []
    for fid in ids:
        r = conn.execute(
            "SELECT id, severity, status FROM findings WHERE id=?", (fid,)
        ).fetchone()
        if r is None:
            raise Refused(404, f"unknown finding {fid}")
        if r["status"] == "resolved":
            raise Refused(409, f"finding {fid} is resolved")
        snap.append({"id": r["id"], "severity": r["severity"]})
    severity = max(
        (s["severity"] for s in snap), key=lambda s: fnd.RANK[s], default="info"
    )
    title = clean_text(title, 120) or "Analysis"
    body = clean_text(body, 6000, True)
    mid = conn.execute(
        "INSERT INTO agent_messages(ts, author, title, body, severity, findings) VALUES(?,?,?,?,?,?)",
        (now, author, title, body, severity, json.dumps(snap)),
    ).lastrowid
    return {"id": mid, "severity": severity, "findings": [s["id"] for s in snap]}


def _ts(t: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(t))


def format_message(conn, settings, msg) -> tuple[str, str]:
    """Agent text first, then facts from the database (not editable by the agent)."""
    snap = json.loads(msg["findings"] or "[]")
    sev = msg["severity"]
    title = f"[{sev.upper()}] {msg['title']}" if snap else msg["title"]
    facts = []
    for s in snap:
        r = conn.execute(
            "SELECT f.*, h.name AS host FROM findings f LEFT JOIN hosts h ON h.id=f.host_id "
            "WHERE f.id=?",
            (s["id"],),
        ).fetchone()
        if r is None:
            facts.append(f"- #{s['id']} (no longer exists)")
            continue
        link = (
            f" {settings.public_url}/findings/{r['id']}" if settings.public_url else ""
        )
        facts.append(
            f"- [{r['severity'].upper()}] {r['host'] or 'hub'}: {r['title']} "
            f"(#{r['id']}, {r['status']}, first seen {_ts(r['first_seen'])}){link}"
        )
    body = msg["body"]
    if facts:
        body += (
            "\n\n--- VigiCortex facts (from the hub, not from the agent) ---\n"
            + "\n".join(facts)
        )
    body += f"\n\nAnalysis by: {msg['author']}"
    return title, body


def mark_covered(conn, msg) -> int:
    """Covered findings count as notified at the severity they had when the agent wrote about them.
    If one escalated since, it stays pending and will be held/sent again at its new level."""
    n = 0
    for s in json.loads(msg["findings"] or "[]"):
        r = conn.execute(
            "SELECT severity, status, notified_sev FROM findings WHERE id=?", (s["id"],)
        ).fetchone()
        if r is None or r["status"] != "open" or r["severity"] != s["severity"]:
            continue
        if fnd.RANK.get(r["notified_sev"], -1) < fnd.RANK[s["severity"]]:
            fnd.mark_notified(conn, s["id"], s["severity"])
            n += 1
    return n


def agent_silence_minutes(conn, now: float) -> float | None:
    r = conn.execute("SELECT value FROM kv WHERE key='agent_last_poll'").fetchone()
    if not r:
        return None
    try:
        return (now - float(r[0])) / 60
    except ValueError:
        return None
