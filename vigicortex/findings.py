"""Unified findings: CVE, watch, log, host-health and hygiene signals share one
model with dedup, severity, ack/mute and auto-resolve."""

from __future__ import annotations

import json
import time

RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEVS = tuple(RANK)


def _rank(s: str | None) -> int:
    return RANK.get(s or "", 0)


def _dump(detail: dict) -> str:
    s = json.dumps(detail, default=str, ensure_ascii=False)
    if len(s) > 8000:
        s = json.dumps({"truncated": True, "head": s[:7000]})
    return s


# Kinds a person may close by hand. The others describe a condition the hub re-evaluates on
# every report or cycle (a vulnerable package, a full disk...): they resolve by themselves
# when the condition is gone, and closing them by hand would only reopen them.
MANUAL_RESOLVE_KINDS = ("log", "security", "hub")


def upsert(
    conn,
    host_id,
    kind: str,
    key: str,
    severity: str,
    title: str,
    detail: dict | None = None,
    now: float | None = None,
    evidence_ts: float | None = None,
) -> tuple[int, str]:
    """Create or refresh a finding. Returns (id, event) where event is one of
    new | reopened | escalated | updated | suppressed.

    `evidence_ts`: when the newest piece of evidence was received. A resolved finding is
    reopened only by evidence newer than its resolution (log rules look back over a window:
    without this, a finding closed by hand would reopen at the next report from the same,
    already-seen events)."""
    now = now if now is not None else time.time()
    if severity not in RANK:
        raise ValueError(f"bad severity {severity!r}")
    title = title[:200]
    d = _dump(detail or {})
    row = conn.execute(
        "SELECT * FROM findings WHERE host_id IS ? AND key=?", (host_id, key)
    ).fetchone()
    if row is None:
        cur = conn.execute(
            "INSERT INTO findings(host_id, kind, key, severity, title, detail, status, "
            "first_seen, last_seen, alert_since) VALUES(?,?,?,?,?,?, 'open', ?, ?, ?)",
            (host_id, kind, key, severity, title, d, now, now, now),
        )
        return cur.lastrowid, "new"
    fid, status, old = row["id"], row["status"], row["severity"]
    event = "updated"
    new_status = status
    if status == "resolved":
        if (
            evidence_ts is not None
            and row["resolved_at"]
            and evidence_ts <= row["resolved_at"]
        ):
            return fid, "suppressed"  # nothing new since it was closed
        new_status, event = "open", "reopened"
    elif status == "acked" and _rank(severity) > _rank(old):
        new_status, event = "open", "escalated"
    elif status == "muted":
        if row["muted_until"] is not None and now >= row["muted_until"]:
            new_status, event = "open", "reopened"
        else:
            event = "suppressed"
    elif status == "open" and _rank(severity) > _rank(old):
        event = "escalated"
    conn.execute(
        "UPDATE findings SET kind=?, severity=?, title=?, detail=?, status=?, last_seen=?, "
        "occurrences=occurrences+1, resolved_at=CASE WHEN ?='open' THEN NULL ELSE resolved_at END, "
        "notified_sev=CASE WHEN ? IN ('reopened') THEN '' ELSE notified_sev END, "
        "alert_since=CASE WHEN ? IN ('reopened', 'escalated') THEN ? ELSE alert_since END WHERE id=?",
        (kind, severity, title, d, new_status, now, new_status, event, event, now, fid),
    )
    return fid, event


def resolve_absent(
    conn, host_id, kind: str, active_keys: set[str], now: float | None = None
) -> int:
    """Resolve open/acked findings of `kind` for the host whose key is no
    longer produced. Muted findings are left to their own expiry."""
    now = now if now is not None else time.time()
    rows = conn.execute(
        "SELECT id, key FROM findings WHERE host_id IS ? AND kind=? AND status IN ('open','acked')",
        (host_id, kind),
    ).fetchall()
    n = 0
    for r in rows:
        if r["key"] not in active_keys:
            conn.execute(
                "UPDATE findings SET status='resolved', resolved_at=? WHERE id=?",
                (now, r["id"]),
            )
            n += 1
    return n


def set_status(
    conn,
    fid: int,
    action: str,
    note: str = "",
    until: float | None = None,
    now: float | None = None,
) -> bool:
    now = now if now is not None else time.time()
    row = conn.execute("SELECT id FROM findings WHERE id=?", (fid,)).fetchone()
    if row is None:
        return False
    if action == "ack":
        conn.execute(
            "UPDATE findings SET status='acked', acked_at=?, ack_note=? WHERE id=?",
            (now, note[:300], fid),
        )
    elif action == "mute":
        conn.execute(
            "UPDATE findings SET status='muted', muted_until=?, ack_note=? WHERE id=?",
            (until, note[:300], fid),
        )
    elif action == "reopen":
        conn.execute(
            "UPDATE findings SET status='open', muted_until=NULL, resolved_at=NULL, "
            "notified_sev='' WHERE id=?",
            (fid,),
        )
    elif action == "resolve":
        conn.execute(
            "UPDATE findings SET status='resolved', resolved_at=? WHERE id=?",
            (now, fid),
        )
    else:
        raise ValueError("unknown action")
    return True


def add_agent_note(
    conn, fid: int, author: str, text: str, now: float | None = None
) -> bool:
    """Attach an agent/operator annotation. Notes never change status or
    severity: the LLM adds context, it never gates an alert."""
    now = now if now is not None else time.time()
    row = conn.execute("SELECT agent_notes FROM findings WHERE id=?", (fid,)).fetchone()
    if row is None:
        return False
    notes = json.loads(row["agent_notes"] or "[]")[-19:]
    notes.append({"ts": now, "author": author[:40], "text": text[:2000]})
    conn.execute(
        "UPDATE findings SET agent_notes=? WHERE id=?", (json.dumps(notes), fid)
    )
    return True


def pending_notifications(conn, min_severity: str):
    """Open findings at or above the threshold whose current severity was not
    notified yet (new, escalated or reopened)."""
    floor = _rank(min_severity)
    out = []
    for r in conn.execute(
        "SELECT f.*, h.name AS host FROM findings f LEFT JOIN hosts h ON h.id=f.host_id "
        "WHERE f.status='open' ORDER BY f.id"
    ):
        if _rank(r["severity"]) >= floor and _rank(r["severity"]) > _rank(
            r["notified_sev"]
        ):
            out.append(r)
    return out


def mark_notified(conn, fid: int, severity: str) -> None:
    conn.execute("UPDATE findings SET notified_sev=? WHERE id=?", (severity, fid))


def list_findings(
    conn,
    status: str | None = None,
    min_severity: str | None = None,
    host: str | None = None,
    kind: str | None = None,
    limit: int = 200,
):
    q = "SELECT f.*, h.name AS host FROM findings f LEFT JOIN hosts h ON h.id=f.host_id WHERE 1=1"
    args: list = []
    if status:
        q += " AND f.status=?"
        args.append(status)
    if host:
        q += " AND h.name=?"
        args.append(host)
    if kind:
        q += " AND f.kind=?"
        args.append(kind)
    rows = conn.execute(
        q + " ORDER BY f.last_seen DESC LIMIT ?", (*args, max(1, min(limit, 1000)))
    ).fetchall()
    if min_severity:
        rows = [r for r in rows if _rank(r["severity"]) >= _rank(min_severity)]
    rows.sort(key=lambda r: (-_rank(r["severity"]), -r["last_seen"]))
    return rows


def summary(conn) -> dict:
    out = {s: 0 for s in SEVS}
    for r in conn.execute(
        "SELECT severity, COUNT(*) c FROM findings WHERE status='open' GROUP BY severity"
    ):
        out[r["severity"]] = r["c"]
    return out
