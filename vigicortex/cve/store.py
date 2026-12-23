"""CVE exposure queries on top of the pushed inventory and the feed tables.

Everything here is read-only against client data: the hub never contacts a
client. "Is host H exposed to CVE-X?" is answered from the package list H
pushed (<= 15 min old) and the vulnerability feeds.
"""

from __future__ import annotations

import re

from .match import (
    OPEN_NO_FIX,
    _major_minor,
    build_scan,
    classify_release,
    match_debian,
    match_ubuntu,
)
from .versions import vercmp

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,9}$")
SEV_RANK = {None: 0, "": 0, "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEBIAN_CODENAMES = {"11": "bullseye", "12": "bookworm", "13": "trixie"}
UBUNTU_CODENAMES = {"20.04": "focal", "22.04": "jammy", "24.04": "noble"}


# ---------------------------------------------------------------- host target --
def host_target(h, debian_suites, ubuntu_codenames) -> tuple[str, str, str]:
    """-> (family, suite, status). status: ok | unsupported.

    Only plain Debian and Ubuntu are matched: derivatives (Mint, Pop!_OS, ...)
    ship their own versions, so a verdict would be a guess. They are reported
    as `unsupported`, never as clean."""
    os_id = (h["os_id"] or "").lower()
    ver = h["os_version"] or ""
    code = (h["os_codename"] or "").lower()
    if os_id == "debian":
        code = code or DEBIAN_CODENAMES.get(ver.split(".")[0], "")
        return ("debian", code, "ok" if code in debian_suites else "unsupported")
    if os_id == "ubuntu":
        code = code or UBUNTU_CODENAMES.get(ver, "")
        return ("ubuntu", code, "ok" if code in ubuntu_codenames else "unsupported")
    return (os_id or "unknown", code, "unsupported")


def feed_has_data(conn, family: str, suite: str) -> bool:
    if family == "debian":
        return (
            conn.execute(
                "SELECT 1 FROM st_entries WHERE suite=? LIMIT 1", (suite,)
            ).fetchone()
            is not None
        )
    if family == "ubuntu":
        return (
            conn.execute(
                "SELECT 1 FROM oval_entries WHERE codename=? LIMIT 1", (suite,)
            ).fetchone()
            is not None
        )
    return False


# --------------------------------------------------------------- DB-backed views --
class DbSt:
    """Debian tracker view backed by st_entries (one suite)."""

    def __init__(self, conn, suite: str):
        self.conn, self.suite = conn, suite

    def cves(self, source: str):
        rows = self.conn.execute(
            "SELECT cve, status, sec, arc, fver, urgency, nodsa FROM st_entries "
            "WHERE source=? AND suite=?",
            (source, self.suite),
        ).fetchall()
        if not rows:
            return None
        return {
            r["cve"]: {
                self.suite: {
                    "status": r["status"],
                    "sec": r["sec"],
                    "arc": r["arc"],
                    "fver": r["fver"],
                    "urgency": r["urgency"],
                    "nodsa_reason": r["nodsa"],
                }
            }
            for r in rows
        }

    def kernel_sources(self) -> list[str]:
        return [
            r[0]
            for r in self.conn.execute(
                "SELECT DISTINCT source FROM st_entries WHERE suite=? AND "
                "(source='linux' OR source LIKE 'linux-%')",
                (self.suite,),
            )
        ]


class DbOval:
    def __init__(self, conn, codename: str):
        self.conn, self.codename = conn, codename

    def cves(self, pkg: str):
        rows = self.conn.execute(
            "SELECT cve, sec, sev FROM oval_entries WHERE pkg=? AND codename=?",
            (pkg, self.codename),
        ).fetchall()
        if not rows:
            return None
        return {
            r["cve"]: {self.codename: {"sec": r["sec"], "sev": r["sev"]}} for r in rows
        }


def _pkg_rows(conn, host_id: int) -> list[dict]:
    return [
        dict(r)
        for r in conn.execute(
            "SELECT name, version, source, srcversion FROM packages WHERE host_id=?",
            (host_id,),
        )
    ]


# --------------------------------------------------------------------- matching --
def match_host(conn, host, debian_suites, ubuntu_codenames) -> tuple[str, list[dict]]:
    """-> (status, vulns). status: ok | unsupported | no-feed | no-inventory."""
    family, suite, st = host_target(host, debian_suites, ubuntu_codenames)
    if st != "ok":
        return "unsupported", []
    pkgs = _pkg_rows(conn, host["id"])
    if not pkgs:
        return "no-inventory", []
    if not feed_has_data(conn, family, suite):
        return "no-feed", []
    scan = build_scan(family, host["kernel"], pkgs)
    if family == "debian":
        return "ok", match_debian(scan, DbSt(conn, suite), suite)
    return "ok", match_ubuntu(scan, DbOval(conn, suite), suite)


def storable(v: dict) -> bool:
    """Keep what is actionable or at least medium-severity and unfixed. Low and
    unrated unfixed CVEs are the long tail that drowns an operator; they are
    still answered live by who_is_affected()."""
    c = v["classification"]
    if c == "update-available":
        return True
    return c in OPEN_NO_FIX and SEV_RANK.get(v.get("severity"), 0) >= 2


def rematch_host(conn, host, debian_suites, ubuntu_codenames) -> dict:
    status, vulns = match_host(conn, host, debian_suites, ubuntu_codenames)
    conn.execute("DELETE FROM cve_matches WHERE host_id=?", (host["id"],))
    keep = [v for v in vulns if storable(v)]
    conn.executemany(
        "INSERT OR REPLACE INTO cve_matches(host_id, cve, package, installed, fixed, "
        "severity, classification) VALUES(?,?,?,?,?,?,?)",
        [
            (
                host["id"],
                v["id"],
                v["package"],
                v["installed"],
                v["fixed"],
                v.get("severity"),
                v["classification"],
            )
            for v in keep
        ],
    )
    return {"status": status, "matched": len(vulns), "stored": len(keep)}


# ---------------------------------------------------------- "who is exposed" --
def _host_sources(conn, host_id: int) -> dict[str, str]:
    """source package -> installed source version."""
    out: dict[str, str] = {}
    for r in conn.execute(
        "SELECT COALESCE(NULLIF(source,''), name) AS src, "
        "COALESCE(NULLIF(srcversion,''), version) AS sv FROM packages WHERE host_id=?",
        (host_id,),
    ):
        out.setdefault(r["src"], r["sv"])
    return out


def who_is_affected(conn, cve: str, debian_suites, ubuntu_codenames) -> dict:
    """Exposure of every active host to one CVE, computed live from the feeds.

    Per-host `state`:
      affected     installed version is below the fix (apt can fix it)
      exposed-nofix vulnerable and no fix is available (unfixed / won't fix / ...)
      fixed        package installed at or above the fix
      not-installed the affected package is not on the host
      no-entry     the feed has no entry for this CVE on this release
      unsupported  OS/release not covered by the matchers
      no-inventory host has not pushed its package list yet
      no-feed      feed data for this release is not loaded yet
    `known` is False when no feed has ever heard of this CVE: a brand-new CVE
    is NOT the same as "nobody is affected".
    """
    cve = cve.strip().upper()
    if not CVE_RE.match(cve):
        raise ValueError("not a CVE identifier")
    st_rows = conn.execute("SELECT * FROM st_entries WHERE cve=?", (cve,)).fetchall()
    ov_rows = conn.execute("SELECT * FROM oval_entries WHERE cve=?", (cve,)).fetchall()
    known = bool(st_rows or ov_rows)
    hosts = conn.execute(
        "SELECT * FROM hosts WHERE status='active' ORDER BY name"
    ).fetchall()
    result = []
    for h in hosts:
        family, suite, tstatus = host_target(h, debian_suites, ubuntu_codenames)
        row: dict = {
            "host": h["name"],
            "os": h["os_pretty"] or f"{h['os_id']} {h['os_version']}",
            "last_seen": h["last_seen"],
            "state": "no-entry",
            "package": None,
            "installed": None,
            "fixed": None,
            "severity": None,
        }
        if tstatus != "ok":
            row["state"] = "unsupported"
        elif (
            conn.execute(
                "SELECT 1 FROM packages WHERE host_id=? LIMIT 1", (h["id"],)
            ).fetchone()
            is None
        ):
            row["state"] = "no-inventory"
        elif not feed_has_data(conn, family, suite):
            row["state"] = "no-feed"
        elif family == "debian":
            _debian_state(
                conn, h, suite, [r for r in st_rows if r["suite"] == suite], row
            )
        else:
            _ubuntu_state(
                conn, h, suite, [r for r in ov_rows if r["codename"] == suite], row
            )
        result.append(row)
    counts: dict[str, int] = {}
    for r in result:
        counts[r["state"]] = counts.get(r["state"], 0) + 1
    meta = {
        r["name"]: {"fetched_at": r["fetched_at"], "ok": bool(r["ok"])}
        for r in conn.execute("SELECT * FROM feed_meta")
    }
    return {
        "cve": cve,
        "known": known,
        "counts": counts,
        "hosts": result,
        "feeds": meta,
        "exposed": [
            r["host"] for r in result if r["state"] in ("affected", "exposed-nofix")
        ],
    }


def _debian_state(conn, h, suite, rows, out) -> None:
    if not rows:
        return
    srcs = _host_sources(conn, h["id"])
    kernel = h["kernel"] or ""
    kimg = (
        (
            (
                conn.execute(
                    "SELECT version FROM packages WHERE host_id=? AND name=?",
                    (h["id"], f"linux-image-{kernel}"),
                ).fetchone()
            )
            or [None]
        )[0]
        if kernel
        else None
    )
    candidates = []
    krows = [
        r for r in rows if r["source"] == "linux" or r["source"].startswith("linux-")
    ]
    other = [r for r in rows if r not in krows]
    for r in other:
        inst = srcs.get(r["source"])
        if inst is not None:
            candidates.append((r, inst, False))
    if krows and kimg:
        mm = _major_minor(kimg)
        pick = next(
            (r for r in krows if r["sec"] and _major_minor(r["sec"]) == mm), None
        ) or next((r for r in krows if r["source"] == "linux"), None)
        if pick:
            candidates.append((pick, kimg, True))
    if not candidates:
        out["state"] = "not-installed"
        return
    best = None
    for r, inst, is_kernel in candidates:
        cls = classify_release(
            r["status"],
            r["sec"],
            r["arc"],
            inst,
            r["fver"],
            nodsa_reason=r["nodsa"],
            kernel=is_kernel,
        )
        item = (cls, r, inst)
        if best is None or _state_rank(cls) > _state_rank(best[0]):
            best = item
    if best is not None:  # candidates non-vide : toujours assigné
        cls, r, inst = best
        out.update(
            {
                "package": r["source"],
                "installed": inst,
                "fixed": r["sec"] or r["arc"],
                "classification": cls,
                "severity": {"high": "high", "medium": "medium", "low": "low"}.get(
                    r["urgency"]
                ),
            }
        )
        out["state"] = _state_from_class(cls)


def _ubuntu_state(conn, h, codename, rows, out) -> None:
    if not rows:
        return
    have = {
        r["name"]: r["version"]
        for r in conn.execute(
            "SELECT name, version FROM packages WHERE host_id=?", (h["id"],)
        )
    }
    best = None
    for r in rows:
        inst = have.get(r["pkg"])
        if inst is None:
            continue
        cls = "update-available" if vercmp(inst, r["sec"]) < 0 else "fixed"
        if best is None or _state_rank(cls) > _state_rank(best[0]):
            best = (cls, r, inst)
    if best is None:
        out["state"] = "not-installed"
        return
    cls, r, inst = best
    out.update(
        {
            "package": r["pkg"],
            "installed": inst,
            "fixed": r["sec"],
            "classification": cls,
            "severity": r["sev"],
        }
    )
    out["state"] = _state_from_class(cls)


def _state_rank(cls: str) -> int:
    return {
        "update-available": 5,
        "unfixed": 4,
        "debian-wont-fix": 4,
        "unfixable-release": 4,
        "undetermined": 3,
        "fixed": 1,
        "package-removed": 0,
    }.get(cls, 2)


def _state_from_class(cls: str) -> str:
    if cls == "update-available":
        return "affected"
    if cls in OPEN_NO_FIX:
        return "exposed-nofix"
    return "fixed"


# ------------------------------------------------------------ package query --
_PKGQ = re.compile(
    r"^([a-z0-9][a-z0-9+.\-]*)\s*(<=|<|>=|>|=)?\s*([A-Za-z0-9:.+~\-]+)?$"
)


def parse_package_target(target: str):
    m = _PKGQ.match(target.strip())
    if not m:
        raise ValueError("expected 'package' or 'package<version' (also <=, >, >=, =)")
    name, op, ver = m.groups()
    if (op is None) != (ver is None):
        raise ValueError("operator and version must go together")
    return name, op, ver


def package_query(conn, target: str) -> dict:
    """Which active hosts have package `name` (binary or source name),
    optionally filtered by a version constraint evaluated with dpkg rules."""
    name, op, ver = parse_package_target(target)
    rows = conn.execute(
        "SELECT h.name AS host, h.last_seen, p.name, p.version, p.source FROM packages p "
        "JOIN hosts h ON h.id=p.host_id WHERE h.status='active' AND "
        "(p.name=? OR p.source=?) ORDER BY h.name, p.name",
        (name, name),
    ).fetchall()
    cmp_ok = {
        "<": lambda c: c < 0,
        "<=": lambda c: c <= 0,
        ">": lambda c: c > 0,
        ">=": lambda c: c >= 0,
        "=": lambda c: c == 0,
    }
    out, seen = [], set()
    for r in rows:
        match = True if op is None else cmp_ok[op](vercmp(r["version"], ver))
        key = (r["host"], r["name"])
        if key in seen:
            continue
        seen.add(key)
        out.append(
            {
                "host": r["host"],
                "package": r["name"],
                "version": r["version"],
                "matches": match,
                "last_seen": r["last_seen"],
            }
        )
    total = conn.execute("SELECT COUNT(*) FROM hosts WHERE status='active'").fetchone()[
        0
    ]
    return {
        "target": target,
        "hosts_checked": total,
        "matching": [x["host"] for x in out if x["matches"]],
        "details": out,
    }
