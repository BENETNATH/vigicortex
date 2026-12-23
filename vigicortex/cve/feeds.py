"""Vulnerability feeds: Debian Security Tracker (JSON) and Ubuntu OVAL (XML).

Both feeds are downloaded to a temp file and parsed as a STREAM, so a small hub
VM never holds a 90 MB JSON or a 200 MB XML in memory. Parsed rows go to a
staging table; the live table is swapped in one short transaction, so readers
and the ingest path are never blocked for long, and a failed sync leaves the
previous data untouched.

Network access is injectable (`fetch`) so the whole module is tested offline.
"""

from __future__ import annotations

import bz2
import gzip
import json
import os
import shutil
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable, Iterator
from typing import IO

from .. import db as dbm

MAX_ST_BYTES = 600 * 1024 * 1024
MAX_OVAL_BYTES = 200 * 1024 * 1024
_OVAL_NS = "http://oval.mitre.org/XMLSchema/oval-definitions-5"


# ------------------------------------------------------------------ download --
def download(
    url: str, dest: str, max_bytes: int, etag: str | None = None, timeout: int = 300
) -> dict:
    """GET url -> dest (streamed, size-capped, gzip-aware, conditional).

    Only https is accepted (plus plain http to loopback for local mirrors).
    Returns {"status": "ok"|"not-modified", "etag": str|None}.
    """
    if not (url.startswith(("https://", "http://127.0.0.1", "http://localhost"))):
        raise ValueError(f"refusing non-https feed URL: {url}")
    headers = {"User-Agent": "vigicortex-feed/2", "Accept-Encoding": "gzip"}
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return {"status": "not-modified", "etag": etag}
        raise
    with resp:
        src = (
            gzip.GzipFile(fileobj=resp)
            if resp.headers.get("Content-Encoding") == "gzip"
            else resp
        )
        total = 0
        with open(dest, "wb") as out:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"feed larger than {max_bytes} bytes")
                out.write(chunk)
        return {"status": "ok", "etag": resp.headers.get("ETag")}


# --------------------------------------------------------- streaming JSON ----
def iter_json_object_items(
    fp, chunk_size: int = 1 << 20
) -> Iterator[tuple[str, object]]:
    """Yield (key, value) for each member of a top-level JSON object, reading
    the stream incrementally (memory = one member, not the whole document)."""
    dec = json.JSONDecoder()
    buf = ""
    pos = 0
    eof = False

    grow = 1

    def more() -> bool:
        """Read more input; the read size doubles while one member is still
        incomplete, so huge members cost O(n log n), not O(n^2)."""
        nonlocal buf, pos, eof, grow
        data = fp.read(chunk_size * grow)
        grow = min(grow * 2, 64)
        if not data:
            eof = True
            return False
        buf = buf[pos:] + data
        pos = 0
        return True

    def skip_ws(chars: str) -> None:
        nonlocal pos
        while True:
            while pos < len(buf) and buf[pos] in chars:
                pos += 1
            if pos < len(buf) or not more():
                return

    skip_ws(" \t\r\n")
    if pos >= len(buf) or buf[pos] != "{":
        raise ValueError("feed is not a JSON object")
    pos += 1
    first = True
    while True:
        skip_ws(" \t\r\n")
        if pos >= len(buf):
            raise ValueError("truncated JSON feed")
        if buf[pos] == "}":
            return
        if not first:
            if buf[pos] != ",":
                raise ValueError("malformed JSON feed (expected ',' or '}')")
            pos += 1
            skip_ws(" \t\r\n")
            if pos >= len(buf):
                raise ValueError("truncated JSON feed")
            if buf[pos] == "}":
                raise ValueError("malformed JSON feed (trailing comma)")
        first = False
        # key
        while True:
            try:
                key, end = dec.raw_decode(buf, pos)
                break
            except json.JSONDecodeError:
                if not more():
                    raise ValueError("truncated JSON feed (key)") from None
        pos = end
        skip_ws(" \t\r\n")
        if pos >= len(buf) or buf[pos] != ":":
            raise ValueError("malformed JSON feed (expected ':')")
        pos += 1
        skip_ws(" \t\r\n")
        while True:
            try:
                value, end = dec.raw_decode(buf, pos)
                break
            except json.JSONDecodeError:
                if not more():
                    raise ValueError("truncated JSON feed (value)") from None
        pos = end
        grow = 1
        yield key, value
        if len(buf) - pos < chunk_size // 2 and not eof:
            buf = buf[pos:]
            pos = 0


# ------------------------------------------------------------ Debian tracker --
def _st_rows(source: str, cves: object, suites: tuple[str, ...]):
    if not isinstance(cves, dict):
        return
    for cid, entry in cves.items():
        if not isinstance(entry, dict):
            continue
        releases = entry.get("releases") or {}
        for suite in suites:
            rel = releases.get(suite)
            if not isinstance(rel, dict):
                continue
            repos = rel.get("repositories") or {}
            yield (
                source,
                cid,
                suite,
                rel.get("status"),
                repos.get(f"{suite}-security"),
                repos.get(suite),
                rel.get("fixed_version"),
                rel.get("urgency"),
                rel.get("nodsa_reason"),
            )


def load_debian_st(db_path, fp, suites: tuple[str, ...]) -> int:
    """Stream the tracker JSON into st_entries (staged, then swapped)."""
    conn = dbm.connect(db_path)
    try:
        conn.execute("CREATE TEMP TABLE stage_st AS SELECT * FROM st_entries WHERE 0")
        batch: list[tuple] = []
        total = 0
        for source, cves in iter_json_object_items(fp):
            batch.extend(_st_rows(source, cves, suites))
            if len(batch) >= 5000:
                conn.executemany(
                    "INSERT OR REPLACE INTO stage_st VALUES(?,?,?,?,?,?,?,?,?)", batch
                )
                total += len(batch)
                batch.clear()
        if batch:
            conn.executemany(
                "INSERT OR REPLACE INTO stage_st VALUES(?,?,?,?,?,?,?,?,?)", batch
            )
            total += len(batch)
        if total == 0:
            raise ValueError("Debian tracker yielded no rows for the configured suites")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM st_entries")
        conn.execute("INSERT INTO st_entries SELECT * FROM stage_st")
        conn.execute("COMMIT")
        return total
    finally:
        conn.close()


# ----------------------------------------------------------------- Ubuntu OVAL --
def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_oval(open_stream: Callable[[], IO[bytes]], codename: str) -> Iterator[tuple]:
    """Two streaming passes over an OVAL file -> (pkg, cve, codename, sec, sev).

    Pass 1 collects the (small) lookup tables: tests, objects, states and
    variables. Pass 2 walks the definitions. Semantics are those of the v1
    parser: only non-negated `version < fix` leaves count, USN advisories can
    carry several CVEs and several packages, first entry wins.
    """
    tests: dict[str, tuple[str, str]] = {}
    objects: dict[str, tuple[str, object]] = {}  # id -> ("names", [..]) | ("var", ref)
    states: dict[str, str] = {}
    variables: dict[str, list[str]] = {}

    with open_stream() as fh:
        for _ev, el in ET.iterparse(fh, events=("end",)):
            tag = _local(el.tag)
            if tag.endswith("_test") and el.get("id"):
                o = next((c for c in el if _local(c.tag) == "object"), None)
                s = next((c for c in el if _local(c.tag) == "state"), None)
                if o is not None and s is not None:
                    tests[el.get("id")] = (o.get("object_ref"), s.get("state_ref"))
            elif tag.endswith("_object") and el.get("id"):
                names: list[str] = []
                for c in el:
                    if _local(c.tag) == "linux-package":
                        names = [c.get("name") or ""]
                        break
                if names:
                    objects[el.get("id")] = ("names", names)
                else:
                    for c in el:
                        if _local(c.tag) == "name":
                            objects[el.get("id")] = (
                                ("names", [c.get("name")])
                                if c.get("name")
                                else ("var", c.get("var_ref"))
                            )
                            break
            elif tag.endswith("_state") and el.get("id"):
                sec = None
                for c in el:
                    if _local(c.tag) in ("evr", "version") and c.get("operation") in (
                        "less than",
                        "less than or equal",
                    ):
                        sec = (c.text or "").strip() or None
                if sec:
                    states[el.get("id")] = sec
            elif tag == "constant_variable" and el.get("id"):
                variables[el.get("id")] = [
                    (c.text or "").strip()
                    for c in el
                    if _local(c.tag) == "value" and (c.text or "").strip()
                ]
            if tag in (
                "definition",
                "dpkginfo_test",
                "dpkginfo_object",
                "dpkginfo_state",
                "constant_variable",
            ) or tag.endswith(("_test", "_object", "_state")):
                el.clear()

    def obj_names(ref):
        kind = objects.get(ref)
        if not kind:
            return []
        if kind[0] == "names":
            names = kind[1]
            return [n for n in names if n] if isinstance(names, list) else []
        return list(variables.get(kind[1], [])) if isinstance(kind[1], str) else []

    seen: set = set()
    with open_stream() as fh:
        for _ev, d in ET.iterparse(fh, events=("end",)):
            t = _local(d.tag)
            if t != "definition":
                if (
                    t.endswith(("_test", "_object", "_state"))
                    or t == "constant_variable"
                ):
                    d.clear()
                continue
            cves = sorted(
                {
                    r.get("ref_id")
                    for r in d.iter()
                    if _local(r.tag) == "reference"
                    and r.get("source") == "CVE"
                    and r.get("ref_id")
                }
            )
            if cves:
                sev = None
                md = next((c for c in d if _local(c.tag) == "metadata"), None)
                if md is not None:
                    se = next((c for c in md if _local(c.tag) == "severity"), None)
                    if se is not None:
                        sev = (se.get("value") or "").strip() or None
                root_c = next((c for c in d if _local(c.tag) == "criteria"), None)
                if root_c is not None:
                    conds: list = []

                    def walk(node, negated: bool, conds=conds) -> None:
                        for child in node:
                            t = _local(child.tag)
                            n = negated
                            if (child.get("negate") or "false").lower() == "true":
                                n = not n
                            if t == "criterion":
                                if not n:
                                    conds.append(child.get("test_ref"))
                            elif t == "criteria":
                                walk(child, n)

                    walk(root_c, False)
                    for tref in conds:
                        pair = tests.get(tref)
                        if not pair:
                            continue
                        sec = states.get(pair[1])
                        if not sec:
                            continue
                        for name in obj_names(pair[0]):
                            for cve in cves:
                                key = (name, cve)
                                if key in seen:
                                    continue
                                seen.add(key)
                                yield (name, cve, codename, sec, sev)
            d.clear()


def load_oval(db_path, open_stream: Callable[[], IO[bytes]], codename: str) -> int:
    conn = dbm.connect(db_path)
    try:
        conn.execute(
            "CREATE TEMP TABLE stage_oval AS SELECT * FROM oval_entries WHERE 0"
        )
        batch: list[tuple] = []
        total = 0
        for row in parse_oval(open_stream, codename):
            batch.append(row)
            if len(batch) >= 5000:
                conn.executemany(
                    "INSERT OR IGNORE INTO stage_oval VALUES(?,?,?,?,?)", batch
                )
                total += len(batch)
                batch.clear()
        if batch:
            conn.executemany(
                "INSERT OR IGNORE INTO stage_oval VALUES(?,?,?,?,?)", batch
            )
            total += len(batch)
        if total == 0:
            raise ValueError(f"OVAL for {codename} yielded no rows")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM oval_entries WHERE codename=?", (codename,))
        conn.execute("INSERT INTO oval_entries SELECT * FROM stage_oval")
        conn.execute("COMMIT")
        return total
    finally:
        conn.close()


# ------------------------------------------------------------------- driver --
def _meta(db_path, name: str, ok: bool, detail: str) -> None:
    with dbm.session(db_path) as c:
        c.execute(
            "INSERT INTO feed_meta(name, fetched_at, ok, detail) VALUES(?,?,?,?) "
            "ON CONFLICT(name) DO UPDATE SET fetched_at=excluded.fetched_at, "
            "ok=excluded.ok, detail=excluded.detail",
            (name, time.time(), int(ok), detail[:300]),
        )


def _etag(db_path, name: str) -> str | None:
    with dbm.reader(db_path) as c:
        r = c.execute("SELECT value FROM kv WHERE key=?", (f"etag:{name}",)).fetchone()
        return r[0] if r else None


def _set_etag(db_path, name: str, etag: str | None) -> None:
    if not etag:
        return
    with dbm.session(db_path) as c:
        c.execute(
            "INSERT INTO kv(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE "
            "SET value=excluded.value",
            (f"etag:{name}", etag),
        )


def _sync_feed(
    db_path,
    name: str,
    url: str,
    filename: str,
    max_bytes: int,
    load,
    fetch=download,
    tmp_root: str | None = None,
) -> dict:
    tmpdir = tempfile.mkdtemp(prefix="vc-feed-", dir=tmp_root)
    try:
        dest = os.path.join(tmpdir, filename)
        r = fetch(url, dest, max_bytes, _etag(db_path, name))
        if r.get("status") == "not-modified":
            _meta(db_path, name, True, "not modified")
            return {"feed": name, "status": "not-modified"}
        rows = load(db_path, dest)
        _set_etag(db_path, name, r.get("etag"))
        _meta(db_path, name, True, f"{rows} rows")
        return {"feed": name, "status": "refreshed", "rows": rows}
    except Exception as e:  # noqa: BLE001 — previous data stays in place
        _meta(db_path, name, False, str(e))
        return {"feed": name, "status": "error", "error": str(e)}
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def sync_debian(
    db_path,
    url: str,
    suites: tuple[str, ...],
    fetch=download,
    tmp_root: str | None = None,
) -> dict:
    def load(db, dest):
        with open(dest, "r", encoding="utf-8") as fp:
            return load_debian_st(db, fp, suites)

    return _sync_feed(
        db_path, "debian-st", url, "st.json", MAX_ST_BYTES, load, fetch, tmp_root
    )


def sync_ubuntu(
    db_path, base: str, codename: str, fetch=download, tmp_root: str | None = None
) -> dict:
    def load(db, dest):
        return load_oval(db, lambda: bz2.open(dest, "rb"), codename)

    return _sync_feed(
        db_path,
        f"ubuntu-{codename}",
        f"{base.rstrip('/')}/com.ubuntu.{codename}.usn.oval.xml.bz2",
        "oval.xml.bz2",
        MAX_OVAL_BYTES,
        load,
        fetch,
        tmp_root,
    )


MIN_FEED_FREE_BYTES = (
    512 * 1024 * 1024
)  # download + staging tables + swap need room; refuse early otherwise


def sync_all(settings, fetch=download) -> list[dict]:
    """Downloads go to the data directory (on disk), never to /tmp: on small VMs /tmp is often a
    RAM-backed tmpfs and a large feed would eat the hub's memory budget."""
    names = (["debian-st"] if settings.debian_suites else []) + [
        f"ubuntu-{cn}" for cn in settings.ubuntu_codenames
    ]
    tmp_root = os.path.join(str(settings.data_dir), "feeds-tmp")
    try:
        os.makedirs(tmp_root, mode=0o700, exist_ok=True)
        for old in os.listdir(tmp_root):  # leftovers of an interrupted sync
            shutil.rmtree(os.path.join(tmp_root, old), ignore_errors=True)
        free = shutil.disk_usage(tmp_root).free
    except OSError as e:
        free, err = 0, f"data directory not usable: {e}"
    else:
        err = (
            (
                f"not enough disk space for feeds: {free // 2**20} MB free in {settings.data_dir}, "
                f"{MIN_FEED_FREE_BYTES // 2**20} MB needed"
            )
            if free < MIN_FEED_FREE_BYTES
            else ""
        )
    if (
        err
    ):  # previous feed data stays in place; the hub raises a 'feed failing' finding
        for n in names:
            _meta(settings.db_path, n, False, err)
        return [{"feed": n, "status": "error", "error": err} for n in names]
    out = (
        [
            sync_debian(
                settings.db_path,
                settings.feed_debian_url,
                settings.debian_suites,
                fetch,
                tmp_root,
            )
        ]
        if settings.debian_suites
        else []
    )
    for cn in settings.ubuntu_codenames:
        out.append(
            sync_ubuntu(settings.db_path, settings.feed_oval_base, cn, fetch, tmp_root)
        )
    return out
