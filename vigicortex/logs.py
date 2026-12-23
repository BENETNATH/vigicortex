"""Deterministic log analysis on the reduced events clients push.

Clients never ship raw logs: they ship templates (numbers/IPs/ids replaced)
with counts, up to 5 source IPs and one sample line. This module stores them
and turns them into findings with fixed rules, so alerting never depends on
an LLM. Unknown-but-new error templates and sudden spikes are flagged too.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass

from . import findings as fnd

WINDOW = 3600  # rule evaluation window (seconds)
MAX_ROWS_PER_HOST = 200_000


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    pattern: re.Pattern
    sources: re.Pattern | None
    steps: tuple[tuple[int, str], ...]  # (min count in window, severity), ascending
    window: int = WINDOW


def _r(id, title, pattern, steps, sources=None, window=WINDOW) -> Rule:
    return Rule(
        id,
        title,
        re.compile(pattern, re.IGNORECASE),
        re.compile(sources) if sources else None,
        tuple(steps),
        window,
    )


# Shared with the client agent (client/vc-agent keeps a copy; a test asserts they are equal):
# lines matching it are shipped even at info level so the hub can count probes.
WEB_PROBE_PATTERN = (
    r"(\.\./|%2e%2e%2f|/etc/passwd|/\.env|/\.git/|wp-login\.php|xmlrpc\.php|phpmyadmin|"
    r"union(\s|%20|\+)+select|\$\{jndi:|/cgi-bin/|/vendor/phpunit|/actuator|/boaform|"
    r"/HNAP1|/shell\?cd)"
)


RULES: tuple[Rule, ...] = (
    _r(
        "ssh-auth-fail",
        "SSH authentication failures",
        r"^(Failed (password|publickey|keyboard-interactive)|Invalid user|"
        r"Connection closed by (invalid|authenticating) user|"
        r"Disconnected from (invalid|authenticating) user|maximum authentication attempts|"
        r"Unable to negotiate|Received disconnect from .*\[preauth\])",
        [(20, "low"), (60, "medium"), (300, "high")],
        r"^sshd",
    ),
    _r(
        "ssh-root-login",
        "Successful SSH login as root",
        r"^Accepted \w+ for root ",
        [(1, "medium")],
        r"^sshd",
    ),
    # pam_unix lines are left out on purpose: with a directory (SSSD, LDAP, Kerberos) PAM tries
    # pam_unix first, which "fails" for every directory account just before pam_sss succeeds.
    # A real failure is still seen: sshd's "Failed password", pam_sss/pam_ldap failures, sudo's
    # "incorrect password attempts".
    _r(
        "sudo-fail",
        "sudo authentication failures",
        r"^(?!pam_unix\().*(authentication failure|incorrect password attempt|NOT in sudoers)",
        [(3, "low"), (10, "medium")],
        r"^sudo",
    ),
    _r(
        "su-fail",
        "su failures",
        r"^(?!pam_unix\().*(FAILED SU|authentication failure|failed)",
        [(3, "low"), (10, "medium")],
        r"^su(-l)?$",
    ),
    _r(
        "oom-kill",
        "Out-of-memory kills",
        r"(Out of memory|oom-kill|Killed process)",
        [(1, "medium"), (5, "high")],
        r"^kernel$",
    ),
    _r(
        "segfault",
        "Process crashes (segfault)",
        r"segfault at",
        [(5, "low"), (20, "medium")],
        r"^kernel$",
    ),
    _r(
        "kernel-fault",
        "Kernel fault",
        r"(Kernel panic|BUG: |general protection fault|\bOops\b)",
        [(1, "high")],
        r"^kernel$",
    ),
    _r(
        "fs-error",
        "Filesystem or disk I/O errors",
        r"(EXT4-fs error|Buffer I/O error|blk_update_request: I/O error|XFS .*(corrupt|error)|"
        r"I/O error, dev)",
        [(1, "high")],
        r"^kernel$",
    ),
    _r(
        "service-failed",
        "systemd unit failures",
        r"(Failed with result|entered failed state|Main process exited, code=\w+, status=[1-9])",
        [(1, "low"), (5, "medium")],
        r"^systemd$",
    ),
    _r(
        "web-probe",
        "Web scanning / exploitation attempts",
        WEB_PROBE_PATTERN,
        [(10, "low"), (50, "medium"), (500, "high")],
    ),
    # clients collapse access-log lines into "HTTP <METHOD> status=<code>" templates
    _r(
        "web-5xx",
        "Web server errors (HTTP 5xx flood)",
        r"^HTTP [A-Z]+ status=5\d\d$",
        [(50, "low"), (200, "medium"), (1000, "high")],
    ),
    _r(
        "web-4xx",
        "Web client errors (HTTP 4xx flood)",
        r"^HTTP [A-Z]+ status=4\d\d$",
        [(300, "low"), (1500, "medium")],
    ),
)

_FAIL_RULE = next(r for r in RULES if r.id == "ssh-auth-fail")
_ACCEPT = re.compile(r"^Accepted \w+ for ", re.IGNORECASE)


def tpl_hash(src: str, tpl: str) -> str:
    return hashlib.sha1(f"{src}\x00{tpl}".encode("utf-8", "replace")).hexdigest()[:16]


def _clamp_ts(ts, now: float) -> float:
    if ts is None or ts < now - 86400 or ts > now + 60:
        return now
    return float(ts)


def store_events(conn, host_id: int, events, now: float) -> int:
    rows = []
    for e in events:
        rows.append(
            (
                host_id,
                now,
                e.src,
                tpl_hash(e.src, e.tpl),
                e.tpl,
                e.sev,
                e.n,
                json.dumps(e.ips),
                e.sample,
                _clamp_ts(e.first, now),
                _clamp_ts(e.last, now),
            )
        )
    conn.executemany(
        "INSERT INTO log_events(host_id, ts, source, tpl_hash, template, severity, count, ips, "
        "sample, first_ts, last_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
        rows,
    )
    # hard per-host cap: a flooding or compromised client cannot grow the DB unbounded
    over = (
        conn.execute(
            "SELECT COUNT(*) FROM log_events WHERE host_id=?", (host_id,)
        ).fetchone()[0]
        - MAX_ROWS_PER_HOST
    )
    if over > 0:
        conn.execute(
            "DELETE FROM log_events WHERE id IN (SELECT id FROM log_events WHERE host_id=? "
            "ORDER BY ts LIMIT ?)",
            (host_id, over),
        )
    return len(rows)


def _top_ips(rows, n: int = 5) -> dict[str, int]:
    agg: dict[str, int] = {}
    for r in rows:
        for ip, c in json.loads(r["ips"] or "{}").items():
            agg[ip] = agg.get(ip, 0) + c
    return dict(sorted(agg.items(), key=lambda kv: -kv[1])[:n])


def _severity_for(rule: Rule, total: int) -> str | None:
    sev = None
    for threshold, s in rule.steps:
        if total >= threshold:
            sev = s
    return sev


# Rule windows ("N in the last hour") count events that HAPPENED in the window (time given by the
# client, `last_ts`), not events RECEIVED in it: an agent that sends old lines again (lost
# cursor, restored state, first run on a full journal) must not turn yesterday's events into an
# alert every 15 minutes. CLOCK_MARGIN absorbs a small clock difference between client and hub.
CLOCK_MARGIN = 600
_RECENT = "COALESCE(last_ts, ts)>=?"
# every id VC_LOG_RULES_OFF accepts
RULE_IDS = tuple(r.id for r in RULES) + ("ssh-compromise", "novel-errors", "spike")


def evaluate(
    conn, host_id: int, now: float | None = None, disabled: tuple = ()
) -> dict:
    """Recompute every log finding of a host from the stored window.
    `disabled`: rule ids switched off by the operator (VC_LOG_RULES_OFF); their findings resolve."""
    now = now if now is not None else time.time()
    active: set[str] = set()
    for rule in RULES:
        if rule.id in disabled:
            continue
        since = now - rule.window
        rows = [
            r
            for r in conn.execute(
                "SELECT source, template, count, ips, sample, ts FROM log_events "
                "WHERE host_id=? AND ts>=? AND " + _RECENT,
                (host_id, since, since - CLOCK_MARGIN),
            )
            if (rule.sources is None or rule.sources.search(r["source"]))
            and rule.pattern.search(
                r["template"]
                if rule.id != "web-probe"
                else r["template"] + " " + r["sample"]
            )
        ]
        total = sum(r["count"] for r in rows)
        sev = _severity_for(rule, total) if total else None
        if not sev:
            continue
        key = f"log:{rule.id}"
        active.add(key)
        fnd.upsert(
            conn,
            host_id,
            "log",
            key,
            sev,
            f"{rule.title}: {total} in the last hour",
            {
                "rule": rule.id,
                "count": total,
                "window_s": rule.window,
                "top_ips": _top_ips(rows),
                "untrusted_sample": rows[0]["sample"] if rows else "",
            },
            now,
            evidence_ts=max(r["ts"] for r in rows),
        )
    # success after brute force from the same address = probable compromise
    fails_24h = _top_ips_all(conn, host_id, now - 86400, _FAIL_RULE)
    accepts = (
        []
        if "ssh-compromise" in disabled
        else [
            r
            for r in conn.execute(
                "SELECT template, ips, sample, ts FROM log_events WHERE host_id=? AND ts>=? AND source LIKE 'sshd%' AND "
                + _RECENT,
                (host_id, now - 86400, now - 86400 - CLOCK_MARGIN),
            )
            if _ACCEPT.search(r["template"])
        ]
    )
    for r in accepts:
        for ip in json.loads(r["ips"] or "{}"):
            if fails_24h.get(ip, 0) >= 10:
                key = f"log:ssh-compromise:{ip}"
                active.add(key)
                fail = _sample_for_ip(conn, host_id, now - 86400, _FAIL_RULE, ip)
                fnd.upsert(
                    conn,
                    host_id,
                    "log",
                    key,
                    "critical",
                    f"SSH login succeeded from {ip} after {fails_24h[ip]} failures",
                    {
                        "rule": "ssh-compromise",
                        "ip": ip,
                        "failures_24h": fails_24h[ip],
                        # one example line of each (accounts used, time): lets a human tell a
                        # mistyped deployment password from a real compromise
                        "untrusted_sample_success": r["sample"]
                        if ip in (r["sample"] or "")
                        else "",
                        "untrusted_sample_failure": fail,
                    },
                    now,
                    evidence_ts=r["ts"],
                )
    active |= _novelty_and_spikes(conn, host_id, now, disabled)
    resolved = fnd.resolve_absent(conn, host_id, "log", active, now)
    return {"active": sorted(active), "resolved": resolved}


def _sample_for_ip(conn, host_id: int, since: float, rule: Rule, ip: str) -> str:
    for r in conn.execute(
        "SELECT source, template, ips, sample FROM log_events WHERE host_id=? AND ts>=? AND "
        + _RECENT
        + " ORDER BY ts DESC",
        (host_id, since, since - CLOCK_MARGIN),
    ):
        if (
            (rule.sources is None or rule.sources.search(r["source"]))
            and rule.pattern.search(r["template"])
            and ip in json.loads(r["ips"] or "{}")
            and ip in (r["sample"] or "")
        ):
            return r["sample"]
    return ""


def _top_ips_all(conn, host_id: int, since: float, rule: Rule) -> dict[str, int]:
    rows = [
        r
        for r in conn.execute(
            "SELECT source, template, ips FROM log_events WHERE host_id=? AND ts>=? AND "
            + _RECENT,
            (host_id, since, since - CLOCK_MARGIN),
        )
        if (rule.sources is None or rule.sources.search(r["source"]))
        and rule.pattern.search(r["template"])
    ]
    return _top_ips(rows, n=1000)


def _novelty_and_spikes(
    conn, host_id: int, now: float, disabled: tuple = ()
) -> set[str]:
    active: set[str] = set()
    # novelty: error templates whose very first appearance is within 24h, after a
    # baseline of at least 2 days of history (otherwise everything is "new")
    oldest = conn.execute(
        "SELECT MIN(ts) FROM log_events WHERE host_id=?", (host_id,)
    ).fetchone()[0]
    if (
        "novel-errors" not in disabled
        and oldest is not None
        and now - oldest >= 2 * 86400
    ):
        new = conn.execute(
            "SELECT source, template, SUM(count) c, MAX(ts) last FROM log_events WHERE host_id=? AND severity='err' "
            "GROUP BY tpl_hash HAVING MIN(ts) >= ? ORDER BY c DESC LIMIT 10",
            (host_id, now - 86400),
        ).fetchall()
        if new:
            sev = "medium" if len(new) >= 10 else "low"
            key = "log:novel-errors"
            active.add(key)
            fnd.upsert(
                conn,
                host_id,
                "log",
                key,
                sev,
                f"{len(new)}+ new error pattern(s) in the last 24h",
                {
                    "rule": "novel-errors",
                    "untrusted_templates": [
                        {
                            "source": r["source"],
                            "template": r["template"],
                            "count": r["c"],
                        }
                        for r in new
                    ],
                },
                now,
                evidence_ts=max(r["last"] for r in new),
            )
    # spikes: this window vs the per-push average over the previous 7 days
    cur = conn.execute(
        "SELECT tpl_hash, source, template, SUM(count) c FROM log_events WHERE host_id=? AND severity='err' "
        "AND ts>=? GROUP BY tpl_hash HAVING c>=50",
        (host_id, now - 900 - 60),
    ).fetchall()
    for r in [] if "spike" in disabled else cur[:5]:
        base = conn.execute(
            "SELECT AVG(c) FROM (SELECT SUM(count) c FROM log_events WHERE host_id=? AND tpl_hash=? "
            "AND ts<? AND ts>=? GROUP BY CAST(ts/900 AS INTEGER))",
            (host_id, r["tpl_hash"], now - 960, now - 7 * 86400),
        ).fetchone()[0]
        if base and r["c"] >= 5 * base:
            key = f"log:spike:{r['tpl_hash']}"
            active.add(key)
            fnd.upsert(
                conn,
                host_id,
                "log",
                key,
                "medium",
                f"Error spike on {r['source']}: {r['c']} (usual ~{int(base)})",
                {
                    "rule": "spike",
                    "untrusted_template": r["template"],
                    "count": r["c"],
                    "baseline": round(base, 1),
                },
                now,
            )
    return active
