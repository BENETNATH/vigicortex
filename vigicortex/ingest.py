"""Ingest pipeline: validated report -> database. Runs inside one transaction."""

from __future__ import annotations

import json
import time

from . import analysis, logs
from . import db as dbm
from . import findings as fnd
from .cve import store
from .models import Report
from .security import clean_text, eq, hash_secret, new_token, normalize_code


class IngestError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def enroll(
    conn,
    code: str,
    hostname: str,
    machine: str,
    client_version: str,
    now: float | None = None,
) -> tuple[str, int]:
    """Consume a single-use code and create the host. Returns (token, host_id)."""
    now = now if now is not None else time.time()
    code_hash = hash_secret(normalize_code(code))
    row = conn.execute(
        "SELECT * FROM enroll_codes WHERE code_hash=?", (code_hash,)
    ).fetchone()
    if row is None or row["used_at"] is not None or row["expires_at"] < now:
        raise IngestError(403, "invalid or expired enrollment code")
    # the code is bound to the name typed when it was created: short name, case-insensitive
    if (
        row["label"]
        and row["label"].split(".")[0].lower() != (hostname or "").split(".")[0].lower()
    ):
        raise IngestError(
            403,
            f"this enrollment code is for host '{row['label']}' but this machine is named "
            f"'{hostname}' (hostname -s): create a code for '{hostname}' (the code was not used)",
        )
    if conn.execute(
        "SELECT 1 FROM hosts WHERE name=? AND status='active'", (hostname,)
    ).fetchone():
        raise IngestError(
            409, "a host with this name is already enrolled; revoke it first"
        )
    cur = conn.execute(
        "UPDATE enroll_codes SET used_at=?, used_by=? WHERE code_hash=? AND used_at IS NULL",
        (now, hostname, code_hash),
    )
    if cur.rowcount != 1:  # lost a race: single use is enforced by the UPDATE
        raise IngestError(403, "invalid or expired enrollment code")
    token = new_token("vct")
    # a revoked host of the same name keeps its row until retention purge: free the name
    conn.execute(
        "UPDATE hosts SET name = name || '#revoked-' || id WHERE name=? AND status='revoked'",
        (hostname,),
    )
    hid = conn.execute(
        "INSERT INTO hosts(name, token_hash, machine_hash, created_at, client_version) VALUES(?,?,?,?,?)",
        (hostname, hash_secret(token), machine, now, client_version),
    ).lastrowid
    dbm.audit(conn, "enroll", "host-enrolled", hostname)
    return token, hid


def handle_report(
    conn, host, report: Report, ip: str, settings, now: float | None = None
) -> dict:
    now = now if now is not None else time.time()
    hid = host["id"]
    if report.machine:
        if host["machine_hash"] and not eq(report.machine, host["machine_hash"]):
            fnd.upsert(
                conn,
                hid,
                "security",
                "security:token-reuse",
                "critical",
                "Token used from a different machine than the one enrolled",
                {
                    "ip": ip,
                    "expected": host["machine_hash"][:8],
                    "got": report.machine[:8],
                },
                now,
            )
            dbm.audit(conn, "ingest", "machine-mismatch", host["name"])
            # returned, not raised: the transaction must COMMIT the finding
            return {"reject": (403, "machine identity mismatch")}
        if not host["machine_hash"]:
            conn.execute(
                "UPDATE hosts SET machine_hash=? WHERE id=?", (report.machine, hid)
            )
            row = conn.execute(
                "SELECT id FROM findings WHERE host_id=? AND key=? "
                "AND status IN ('open','acked')",
                (hid, "security:machine-id-absent"),
            ).fetchone()
            if row:
                fnd.set_status(conn, row["id"], "resolve", now=now)
    elif host["machine_hash"]:
        # token bound to an identity the agent no longer reports: dropping the field must not
        # silently disable the binding (a copied token in a container without machine-id)
        return {"reject": (403, "machine identity missing")}
    else:
        fnd.upsert(
            conn,
            hid,
            "security",
            "security:machine-id-absent",
            "low",
            "Agent reports no machine identity: its token is not bound to the machine",
            {
                "ip": ip,
                "note": "no machine-id on the client (container?); "
                "revoke and re-enroll from the real machine when one appears",
            },
            now,
        )
    o = report.os
    conn.execute(
        "UPDATE hosts SET last_seen=?, last_ip=?, client_version=?, os_id=?, os_like=?, os_version=?, "
        "os_codename=?, os_pretty=?, kernel=?, reboot_required=? WHERE id=?",
        (
            now,
            ip[:64],
            report.client_version,
            o.id,
            o.id_like,
            o.version,
            o.codename,
            clean_text(o.pretty, 100),
            o.kernel,
            int(o.reboot_required),
            hid,
        ),
    )
    fresh = conn.execute("SELECT * FROM hosts WHERE id=?", (hid,)).fetchone()

    inventory_changed = False
    if report.packages is not None:
        conn.execute("DELETE FROM packages WHERE host_id=?", (hid,))
        conn.executemany(
            "INSERT OR REPLACE INTO packages(host_id, name, version, source, srcversion, arch) VALUES(?,?,?,?,?,?)",
            [
                (hid, p.name, p.version, p.source, p.srcversion, p.arch)
                for p in report.packages
            ],
        )
        conn.execute(
            "UPDATE hosts SET inventory_hash=?, inventory_at=? WHERE id=?",
            (report.inventory_hash, now, hid),
        )
        inventory_changed = True
    prev = conn.execute(
        "SELECT ports FROM host_state WHERE host_id=?", (hid,)
    ).fetchone()
    previous_ports = json.loads(prev["ports"]) if prev else []
    m = report.metrics
    conn.execute(
        "INSERT INTO host_state(host_id, updated_at, metrics, disks, containers, ports, hygiene, collection) "
        "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(host_id) DO UPDATE SET updated_at=excluded.updated_at, "
        "metrics=excluded.metrics, disks=excluded.disks, containers=excluded.containers, "
        "ports=excluded.ports, hygiene=excluded.hygiene, collection=excluded.collection",
        (
            hid,
            now,
            json.dumps(m.model_dump() if m else {}),
            json.dumps([d.model_dump() for d in report.disks]),
            json.dumps([c.model_dump() for c in report.containers]),
            json.dumps([p.model_dump() for p in report.ports]),
            json.dumps(report.hygiene),
            json.dumps(report.collection.model_dump() if report.collection else {}),
        ),
    )
    if m:
        worst = max((d.used_pct for d in report.disks), default=None)
        conn.execute(
            "INSERT INTO metrics_hist(host_id, ts, load1, mem_pct, disk_pct) VALUES(?,?,?,?,?)",
            (hid, now, m.load1, m.mem_pct, worst),
        )
    if report.logs:
        logs.store_events(conn, hid, report.logs, now)
    logs.evaluate(conn, hid, now, settings.log_rules_off)
    analysis.health_findings(conn, fresh, report, previous_ports, now)
    analysis.collection_findings(conn, hid, report.collection, now)
    analysis._eol_finding(conn, fresh, now, settings.eol_dates)
    analysis.container_version_findings(conn, hid, report, now)
    if inventory_changed:
        status = store.rematch_host(
            conn, fresh, settings.debian_suites, settings.ubuntu_codenames
        )["status"]
        analysis.sync_cve_findings(conn, fresh, status, now, settings.eol_dates)
        conn.execute(
            "INSERT INTO kv(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (f"matched:{hid}", feeds_epoch(conn)),
        )
    want = (not inventory_changed) and (
        conn.execute(
            "SELECT COUNT(*) FROM packages WHERE host_id=?", (hid,)
        ).fetchone()[0]
        == 0
        or (
            report.inventory_hash != ""
            and report.inventory_hash != fresh["inventory_hash"]
        )
    )
    return {
        "ok": True,
        "want_inventory": bool(want),
        "interval": settings.cycle_seconds,
        "server_time": int(now),
    }


def feeds_epoch(conn) -> str:
    r = conn.execute("SELECT value FROM kv WHERE key='feeds_epoch'").fetchone()
    return r[0] if r else "0"
