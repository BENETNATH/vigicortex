"""Hub hygiene: bounded retention, purge, integrity, rotated backups, self-checks.

Nothing grows without bound: every table that receives client-driven data has a
retention rule, and the hub reports its own problems as findings."""

from __future__ import annotations

import os
import shutil
import sqlite3
import time
from datetime import datetime, timezone

from . import db as dbm
from . import findings as fnd
from . import notify

DAY = 86400


def purge(conn, settings, now: float | None = None) -> dict:
    now = now if now is not None else time.time()
    out = {}

    def run(name: str, sql: str, args: tuple) -> None:
        out[name] = conn.execute(sql, args).rowcount

    run(
        "log_events",
        "DELETE FROM log_events WHERE ts<?",
        (now - settings.retention_log_days * DAY,),
    )
    run(
        "metrics_hist",
        "DELETE FROM metrics_hist WHERE ts<?",
        (now - settings.retention_metrics_days * DAY,),
    )
    run(
        "findings",
        "DELETE FROM findings WHERE status='resolved' AND resolved_at<?",
        (now - settings.retention_findings_days * DAY,),
    )
    run(
        "digests",
        "DELETE FROM digests WHERE ts<?",
        (now - settings.retention_digest_days * DAY,),
    )
    run("audit", "DELETE FROM audit WHERE ts<?", (now - 365 * DAY,))
    run(
        "agent_messages",
        "DELETE FROM agent_messages WHERE ts<?",
        (now - settings.retention_digest_days * DAY,),
    )
    run(
        "enroll_codes",
        "DELETE FROM enroll_codes WHERE expires_at<? OR used_at<?",
        (now - 7 * DAY, now - 7 * DAY),
    )
    run(
        "revoked_hosts",
        "DELETE FROM hosts WHERE status='revoked' AND revoked_at<?",
        (now - settings.retention_revoked_days * DAY,),
    )
    # a new-listener finding is a prompt to look, not a permanent record
    run(
        "ports_findings",
        "UPDATE findings SET status='resolved', resolved_at=? "
        "WHERE kind='ports' AND status='open' AND first_seen<?",
        (now, now - 7 * DAY),
    )
    # orphan kv markers of deleted hosts
    conn.execute(
        "DELETE FROM kv WHERE key LIKE 'matched:%' AND CAST(substr(key,9) AS INTEGER) "
        "NOT IN (SELECT id FROM hosts)"
    )
    return out


def backup(settings, now: float | None = None) -> str | None:
    """Consistent online backup via the SQLite backup API; keep the last N.
    Returns None (and writes nothing) when the disk cannot hold one more copy safely."""
    now = now if now is not None else time.time()
    d = settings.backup_dir
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    need = 2 * os.path.getsize(settings.db_path) + 64 * 1024 * 1024
    if shutil.disk_usage(d).free < need:
        return None
    dest = d / f"vigicortex-{datetime.fromtimestamp(now, timezone.utc):%Y%m%d}.db"
    tmp = dest.with_suffix(".tmp")
    src = sqlite3.connect(str(settings.db_path))
    try:
        dst = sqlite3.connect(str(tmp))
        try:
            src.backup(dst)
        finally:
            dst.close()
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    except (OSError, sqlite3.Error):
        tmp.unlink(missing_ok=True)  # never leave a half-written copy behind
        raise
    finally:
        src.close()
    files = sorted(d.glob("vigicortex-*.db"))
    for old in files[: -settings.backup_keep]:
        old.unlink(missing_ok=True)
    return str(dest)


def maintain(settings) -> dict:
    conn = dbm.connect(settings.db_path)
    try:
        ok = conn.execute("PRAGMA quick_check").fetchone()[0] == "ok"
        free = conn.execute("PRAGMA freelist_count").fetchone()[0]
        total = conn.execute("PRAGMA page_count").fetchone()[0] or 1
        if free / total > 0.25:
            conn.execute("VACUUM")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        conn.execute("PRAGMA optimize")
        return {"integrity_ok": ok, "freelist_ratio": round(free / total, 3)}
    finally:
        conn.close()


def cert_expiry(path: str) -> float | None:
    """notAfter of a PEM certificate as a UNIX time (stdlib only), None if unreadable."""
    import ssl

    try:
        info = vars(ssl)["_ssl"]._test_decode_cert(
            path
        )  # API C privée, absente de typeshed
        return ssl.cert_time_to_seconds(info["notAfter"])
    except (OSError, ValueError, KeyError, AttributeError):
        return None


def self_checks(
    conn,
    settings,
    integrity_ok: bool = True,
    now: float | None = None,
    backup_error: str | None = None,
) -> None:
    """The hub reports its own condition through the same findings pipeline."""
    now = now if now is not None else time.time()
    active: set[str] = set()

    def flag(key: str, sev: str, title: str, detail: dict | None = None) -> None:
        active.add(key)
        fnd.upsert(conn, None, "hub", key, sev, title, detail or {}, now)

    if not integrity_ok:
        flag("hub:db-integrity", "critical", "Database integrity check failed")
    if backup_error is None:  # not a daily run: keep the last daily verdict
        r = conn.execute(
            "SELECT 1 FROM findings WHERE host_id IS NULL AND key='hub:backup' "
            "AND status!='resolved'"
        ).fetchone()
        if r:
            active.add("hub:backup")
    elif backup_error:
        flag("hub:backup", "high", "Daily backup not made: " + backup_error[:150])
    try:
        du = shutil.disk_usage(settings.data_dir)
        pct = 100 * (du.total - du.free) / du.total
        if pct >= 90:
            flag(
                "hub:disk",
                "high" if pct >= 95 else "medium",
                f"Hub data disk at {pct:.0f}%",
            )
    except OSError:
        pass
    for r in conn.execute("SELECT name, fetched_at, ok FROM feed_meta"):
        if settings.feeds_enabled and (
            not r["ok"] or (now - (r["fetched_at"] or 0)) > 48 * 3600
        ):
            flag(
                f"hub:feed:{r['name']}",
                "medium",
                f"Vulnerability feed {r['name']} is stale or failing",
            )
    if (
        settings.feeds_enabled
        and not conn.execute("SELECT 1 FROM feed_meta LIMIT 1").fetchone()
        and now
        - (conn.execute("SELECT MIN(created_at) FROM hosts").fetchone()[0] or now)
        > DAY
    ):
        flag("hub:feed:none", "medium", "No vulnerability feed has ever been loaded")
    if settings.agent_alerts:
        from . import agent_alerts

        silent = agent_alerts.agent_silence_minutes(conn, now)
        if silent is None:
            r = conn.execute(
                "SELECT value FROM kv WHERE key='agent_mode_since'"
            ).fetchone()
            if r is None:
                conn.execute(
                    "INSERT INTO kv(key, value) VALUES('agent_mode_since', ?)",
                    (str(now),),
                )
            elif now - float(r[0]) > 3600:
                flag(
                    "hub:agent-silent",
                    "high",
                    "AI agent has never polled /api/v1/agent/pending: alerts are "
                    "sent raw after the grace period",
                )
        elif silent > 60:
            flag(
                "hub:agent-silent",
                "high",
                f"AI agent silent for {int(silent)} min: alerts are sent raw "
                "after the grace period",
            )
    if settings.tls_cert:
        exp = cert_expiry(settings.tls_cert)
        if exp is None:
            flag(
                "hub:tls",
                "high",
                "Hub TLS certificate unreadable: " + str(settings.tls_cert)[:100],
            )
        elif exp - now < 30 * DAY:
            days = int((exp - now) // DAY)
            flag(
                "hub:tls",
                "critical" if days < 7 else "high",
                (
                    "Hub TLS certificate EXPIRED"
                    if days < 0
                    else f"Hub TLS certificate expires in {days} days"
                )
                + " (renew: sudo deploy/make-tls.sh --renew --ip <hub address>, then restart the hub)",
            )
    if not notify.channels(settings):
        flag(
            "hub:no-notify",
            "low",
            "No notification channel configured (ntfy / e-mail / webhook)",
        )
    if not conn.execute(
        "SELECT 1 FROM users WHERE role='admin' AND disabled=0 LIMIT 1"
    ).fetchone():
        flag(
            "hub:no-operator",
            "high",
            "No enabled admin account: nobody can manage the portal (sudo vigicortex-hub set-password)",
        )
    fnd.resolve_absent(conn, None, "hub", active, now)
