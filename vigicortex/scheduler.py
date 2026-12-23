"""Background jobs. One 15-minute cycle (configurable) plus a daily job."""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone

from . import analysis, hygiene, ingest, logs, notify
from . import db as dbm
from . import digest as digestm
from .cve import feeds, store

log = logging.getLogger("vigicortex.scheduler")


def _kv_get(c, key: str, default: str = "") -> str:
    r = c.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
    return r[0] if r else default


def _kv_set(c, key: str, value: str) -> None:
    c.execute(
        "INSERT INTO kv(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, value),
    )


def run_cycle(settings, now: float | None = None) -> dict:
    """Everything that must happen every cycle, each step in its own short
    transaction so ingestion is never blocked."""
    now = now if now is not None else time.time()
    out: dict = {}
    with dbm.session(settings.db_path) as c:
        analysis.stale_hosts(c, settings.stale_after_min, now)
    # (re)match hosts whose inventory or the feeds changed since their last match
    with dbm.reader(settings.db_path) as c:
        epoch = ingest.feeds_epoch(c)
        todo = [
            h["id"]
            for h in c.execute("SELECT id FROM hosts WHERE status='active'")
            if _kv_get(c, f"matched:{h['id']}") != epoch
        ]
    for hid in todo:
        with dbm.session(settings.db_path) as c:
            h = c.execute(
                "SELECT * FROM hosts WHERE id=? AND status='active'", (hid,)
            ).fetchone()
            if h is None:
                continue
            status = store.rematch_host(
                c, h, settings.debian_suites, settings.ubuntu_codenames
            )["status"]
            analysis.sync_cve_findings(c, h, status, now, settings.eol_dates)
            _kv_set(c, f"matched:{hid}", epoch)
    out["rematched"] = len(todo)
    with dbm.session(settings.db_path) as c:
        out["watches"] = analysis.evaluate_watches(
            c, settings.debian_suites, settings.ubuntu_codenames, now
        )
        for h in c.execute("SELECT id FROM hosts WHERE status='active'").fetchall():
            logs.evaluate(
                c, h["id"], now, settings.log_rules_off
            )  # resolves findings of quiet hosts
        hygiene.self_checks(c, settings, now=now)
        _kv_set(c, "last_cycle", str(now))
    out["notified"] = notify.dispatch_pending(settings)
    if settings.heartbeat_url:
        out["heartbeat"] = notify.heartbeat(settings)
    return out


def feeds_due(settings, now: float | None = None) -> bool:
    if not settings.feeds_enabled:
        return False
    now = now if now is not None else time.time()
    with dbm.reader(settings.db_path) as c:
        rows = c.execute("SELECT fetched_at, ok FROM feed_meta").fetchall()
    expected = (1 if settings.debian_suites else 0) + len(settings.ubuntu_codenames)
    if len(rows) < expected:
        return True
    # a failing feed is retried every 30 minutes (never hammer the upstream servers)
    return any(
        now - (r["fetched_at"] or 0)
        > (1800 if not r["ok"] else settings.feed_refresh_hours * 3600)
        for r in rows
    )


def sync_feeds(settings) -> list[dict]:
    res = feeds.sync_all(settings)
    if any(r.get("status") == "refreshed" for r in res):
        with dbm.session(settings.db_path) as c:
            _kv_set(
                c, "feeds_epoch", str(int(time.time()))
            )  # forces a rematch of every host
    return res


def run_daily(settings, now: float | None = None, send: bool = True) -> dict:
    now = now if now is not None else time.time()
    out: dict = {}
    with dbm.session(settings.db_path) as c:
        out["purged"] = hygiene.purge(c, settings, now)
    m = hygiene.maintain(settings)
    out["maintenance"] = m
    try:
        out["backup"] = hygiene.backup(settings, now)
        backup_err = (
            "" if out["backup"] else "not enough free disk space for a backup copy"
        )
    except Exception as e:  # noqa: BLE001 — the digest and checks must still run
        out["backup"], backup_err = None, f"backup failed: {type(e).__name__}: {e}"
    with dbm.session(settings.db_path) as c:
        hygiene.self_checks(
            c,
            settings,
            integrity_ok=m["integrity_ok"],
            now=now,
            backup_error=backup_err,
        )
        title, body = digestm.build(c, settings, now)
        c.execute(
            "INSERT INTO digests(ts, kind, title, body, author) VALUES(?,?,?,?,?)",
            (now, "deterministic", title, body, "hub"),
        )
    if send:
        agent_digest = False
        if (
            settings.agent_alerts
        ):  # the agent's own daily synthesis replaces this one when it exists
            with dbm.reader(settings.db_path) as c:
                agent_digest = (
                    c.execute(
                        "SELECT 1 FROM digests WHERE kind='agent' AND ts>?",
                        (now - 24 * 3600,),
                    ).fetchone()
                    is not None
                )
        if agent_digest:
            out["delivered"] = []
            out["digest_note"] = (
                "agent digest posted in the last 24 h: deterministic digest stored, not sent"
            )
        else:
            out["delivered"] = notify.deliver(settings, title, body[:3500], "info")
    return out


class Scheduler(threading.Thread):
    def __init__(self, settings):
        super().__init__(daemon=True, name="vigicortex-scheduler")
        self.s = settings
        self.stop_flag = threading.Event()
        self._feed_thread: threading.Thread | None = None

    def _maybe_feeds(self) -> None:
        if (self._feed_thread and self._feed_thread.is_alive()) or not feeds_due(
            self.s
        ):
            return
        self._feed_thread = threading.Thread(
            target=self._feeds_job, daemon=True, name="vigicortex-feeds"
        )
        self._feed_thread.start()

    def _feeds_job(self) -> None:
        try:
            log.info("feed sync: %s", sync_feeds(self.s))
        except Exception:
            log.exception("feed sync failed")

    def _daily_due(self, now: float) -> bool:
        today = datetime.fromtimestamp(now, timezone.utc)
        if today.hour < self.s.digest_hour_utc:
            return False
        with dbm.reader(self.s.db_path) as c:
            return _kv_get(c, "last_daily") != today.strftime("%Y-%m-%d")

    def run(self) -> None:
        last = 0.0
        while not self.stop_flag.wait(20):
            now = time.time()
            try:
                self._maybe_feeds()
                # alerts leave within ~20 s (or at the end of the agent grace period), not at the next cycle
                notify.dispatch_agent_messages(self.s, now)
                notify.dispatch_pending(self.s, now)
                if now - last >= self.s.cycle_seconds:
                    last = now
                    log.info(
                        "cycle: %s",
                        {
                            k: v
                            for k, v in run_cycle(self.s, now).items()
                            if k != "watches"
                        },
                    )
                if self._daily_due(now):
                    with dbm.session(
                        self.s.db_path
                    ) as c:  # claim the day first: no double run
                        _kv_set(
                            c,
                            "last_daily",
                            datetime.fromtimestamp(now, timezone.utc).strftime(
                                "%Y-%m-%d"
                            ),
                        )
                    log.info(
                        "daily: %s",
                        {
                            k: v
                            for k, v in run_daily(self.s, now).items()
                            if k != "purged"
                        },
                    )
            except Exception:
                log.exception("scheduler iteration failed")
