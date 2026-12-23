"""SQLite storage. One short-lived connection per unit of work (WAL mode)."""

from __future__ import annotations

import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

SCHEMA_VERSION = 5

SCHEMA = """
CREATE TABLE hosts(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  token_hash TEXT NOT NULL UNIQUE,
  machine_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',      -- active | revoked
  created_at REAL NOT NULL,
  revoked_at REAL,
  last_seen REAL,
  last_ip TEXT NOT NULL DEFAULT '',
  client_version TEXT NOT NULL DEFAULT '',
  os_id TEXT NOT NULL DEFAULT '', os_like TEXT NOT NULL DEFAULT '',
  os_version TEXT NOT NULL DEFAULT '', os_codename TEXT NOT NULL DEFAULT '',
  os_pretty TEXT NOT NULL DEFAULT '', kernel TEXT NOT NULL DEFAULT '',
  reboot_required INTEGER NOT NULL DEFAULT 0,
  inventory_hash TEXT NOT NULL DEFAULT '',
  inventory_at REAL,
  tags TEXT NOT NULL DEFAULT ''
);
CREATE TABLE enroll_codes(
  code_hash TEXT PRIMARY KEY,
  label TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used_at REAL,
  used_by TEXT
);
CREATE TABLE packages(
  host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  name TEXT NOT NULL, version TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT '', srcversion TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(host_id, name)
);
CREATE INDEX packages_name ON packages(name);
CREATE TABLE host_state(
  host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
  updated_at REAL NOT NULL,
  metrics TEXT NOT NULL DEFAULT '{}', disks TEXT NOT NULL DEFAULT '[]',
  containers TEXT NOT NULL DEFAULT '[]', ports TEXT NOT NULL DEFAULT '[]',
  hygiene TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE metrics_hist(
  host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  ts REAL NOT NULL, load1 REAL, mem_pct REAL, disk_pct REAL
);
CREATE INDEX metrics_hist_idx ON metrics_hist(host_id, ts);
CREATE TABLE log_events(
  id INTEGER PRIMARY KEY,
  host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  ts REAL NOT NULL, source TEXT NOT NULL, tpl_hash TEXT NOT NULL,
  template TEXT NOT NULL, severity TEXT NOT NULL, count INTEGER NOT NULL,
  ips TEXT NOT NULL DEFAULT '{}', sample TEXT NOT NULL DEFAULT '',
  first_ts REAL, last_ts REAL
);
CREATE INDEX log_events_idx ON log_events(host_id, ts);
CREATE TABLE findings(
  id INTEGER PRIMARY KEY,
  host_id INTEGER REFERENCES hosts(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, key TEXT NOT NULL, severity TEXT NOT NULL,
  title TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'open',        -- open | acked | muted | resolved
  first_seen REAL NOT NULL, last_seen REAL NOT NULL,
  occurrences INTEGER NOT NULL DEFAULT 1,
  resolved_at REAL, acked_at REAL, ack_note TEXT NOT NULL DEFAULT '',
  muted_until REAL, notified_sev TEXT NOT NULL DEFAULT '',
  agent_notes TEXT NOT NULL DEFAULT '[]',
  alert_since REAL,                           -- when it last became new/escalated/reopened (agent grace)
  UNIQUE(host_id, key)
);
CREATE TABLE agent_messages(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, author TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL, severity TEXT NOT NULL,
  findings TEXT NOT NULL DEFAULT '[]',      -- [{"id": n, "severity": s}] snapshot at posting time
  delivered_at REAL, channels TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0,
  next_try REAL NOT NULL DEFAULT 0
);
CREATE INDEX findings_status ON findings(status, severity);
CREATE TABLE digests(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL, author TEXT NOT NULL
);
CREATE TABLE cve_matches(
  host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
  cve TEXT NOT NULL, package TEXT NOT NULL, installed TEXT NOT NULL,
  fixed TEXT, severity TEXT, classification TEXT NOT NULL,
  PRIMARY KEY(host_id, cve, package)
);
CREATE INDEX cve_matches_cve ON cve_matches(cve);
CREATE TABLE st_entries(
  source TEXT NOT NULL, cve TEXT NOT NULL, suite TEXT NOT NULL,
  status TEXT, sec TEXT, arc TEXT, fver TEXT, urgency TEXT, nodsa TEXT,
  PRIMARY KEY(source, cve, suite)
) WITHOUT ROWID;
CREATE INDEX st_entries_cve ON st_entries(cve);
CREATE TABLE oval_entries(
  pkg TEXT NOT NULL, cve TEXT NOT NULL, codename TEXT NOT NULL,
  sec TEXT NOT NULL, sev TEXT,
  PRIMARY KEY(pkg, cve, codename)
) WITHOUT ROWID;
CREATE INDEX oval_entries_cve ON oval_entries(cve);
CREATE TABLE feed_meta(
  name TEXT PRIMARY KEY, fetched_at REAL, ok INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE watches(
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,                          -- cve | package
  target TEXT NOT NULL,                        -- CVE-YYYY-N | pkg or pkg<ver
  severity TEXT NOT NULL DEFAULT 'high',
  enabled INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL,
  last_run REAL, last_result TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE api_tokens(
  token_hash TEXT PRIMARY KEY, label TEXT NOT NULL, scope TEXT NOT NULL,
  created_at REAL NOT NULL, last_used REAL, revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE audit(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, actor TEXT NOT NULL,
  action TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE kv(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE users(
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, last_login REAL, pw_changed_at REAL
);
CREATE TABLE sessions(
  sid_hash TEXT PRIMARY KEY,                   -- SHA-256 of the cookie value; the value is never stored
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at REAL NOT NULL, last_seen REAL NOT NULL, ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions(user_id);
"""


_V4_MFA = """ALTER TABLE users ADD COLUMN email TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN mfa TEXT NOT NULL DEFAULT '';           -- '' | totp | email
ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT '';   -- base32
ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN recovery TEXT NOT NULL DEFAULT '[]';    -- SHA-256 of unused recovery codes
ALTER TABLE sessions ADD COLUMN limited INTEGER NOT NULL DEFAULT 0;  -- 1: may only set up 2FA
CREATE TABLE mfa_challenges(
  id_hash TEXT PRIMARY KEY,                    -- SHA-256 of the cookie / setup handle
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,                       -- login | setup-totp | setup-email
  created_at REAL NOT NULL, sent_at REAL NOT NULL DEFAULT 0,
  code_hash TEXT NOT NULL DEFAULT '',          -- e-mailed code (SHA-256)
  secret TEXT NOT NULL DEFAULT '',             -- pending TOTP secret or e-mail address
  attempts INTEGER NOT NULL DEFAULT 0, ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX mfa_challenges_user ON mfa_challenges(user_id);
"""


_V5_COLLECTION = """ALTER TABLE host_state ADD COLUMN collection TEXT NOT NULL DEFAULT '{}';
"""


def connect(path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


MIGRATIONS = {
    # 1 -> 2: AI-agent-first alerts (grace timestamp per finding, agent messages queue)
    1: "ALTER TABLE findings ADD COLUMN alert_since REAL;\n"
    "UPDATE findings SET alert_since=last_seen;\n"
    + """CREATE TABLE agent_messages(
  id INTEGER PRIMARY KEY, ts REAL NOT NULL, author TEXT NOT NULL,
  title TEXT NOT NULL, body TEXT NOT NULL, severity TEXT NOT NULL,
  findings TEXT NOT NULL DEFAULT '[]',      -- [{"id": n, "severity": s}] snapshot at posting time
  delivered_at REAL, channels TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0,
  next_try REAL NOT NULL DEFAULT 0
);
""",
    # 2 -> 3: portal accounts (roles) and login sessions
    2: """CREATE TABLE users(
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer', 'operator', 'admin')),
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, last_login REAL, pw_changed_at REAL
);
CREATE TABLE sessions(
  sid_hash TEXT PRIMARY KEY,                   -- SHA-256 of the cookie value; the value is never stored
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at REAL NOT NULL, last_seen REAL NOT NULL, ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions(user_id);
""",
    # 3 -> 4: two-factor authentication (authenticator app or e-mailed code)
    3: _V4_MFA,
    # 4 -> 5: what each agent could read (log collection status)
    4: _V5_COLLECTION,
}


def _migrate(conn, ver: int) -> None:
    while ver < SCHEMA_VERSION:
        conn.executescript(
            "BEGIN;" + MIGRATIONS[ver] + f"PRAGMA user_version={ver + 1};COMMIT;"
        )
        ver += 1


def init(path: Path | str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(p)
    try:
        ver = conn.execute("PRAGMA user_version").fetchone()[0]
        if ver == 0:
            conn.executescript(SCHEMA + _V4_MFA + _V5_COLLECTION)
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
        elif ver < SCHEMA_VERSION:
            _migrate(conn, ver)
        elif ver > SCHEMA_VERSION:
            raise RuntimeError(f"database schema {ver} is newer than this code")
    finally:
        conn.close()
    try:
        p.chmod(0o600)
    except OSError:
        pass


@contextmanager
def session(path: Path | str):
    """Connection with an explicit transaction: commit on success, else rollback."""
    conn = connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
        raise
    finally:
        conn.close()


@contextmanager
def reader(path: Path | str):
    conn = connect(path)
    try:
        yield conn
    finally:
        conn.close()


def audit(conn: sqlite3.Connection, actor: str, action: str, detail: str = "") -> None:
    conn.execute(
        "INSERT INTO audit(ts, actor, action, detail) VALUES(?,?,?,?)",
        (time.time(), actor, action, detail[:500]),
    )
