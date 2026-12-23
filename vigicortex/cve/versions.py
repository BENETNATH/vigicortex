"""Debian/Ubuntu version comparison (a faithful port of dpkg's `verrevcmp`).

Pure standard library. tests/test_cve.py cross-checks it against the real
`dpkg --compare-versions` on every pair of a large sample when dpkg is available.
"""

from __future__ import annotations


def _epoch_up_rev(v: str):
    v = v or ""
    if ":" in v:
        e, rest = v.split(":", 1)
        e = int(e) if e.isdigit() else 0
    else:
        e, rest = 0, v
    idx = rest.rfind("-")
    if idx >= 0:
        return e, rest[:idx], rest[idx + 1 :]
    return e, rest, ""


def _order(c: str) -> int:
    """dpkg's character weight: '~' < end of string < letters < everything else."""
    if c.isdigit():
        return 0
    if c.isalpha() and c.isascii():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256


def _cmp_upstream(a: str, b: str) -> int:
    """dpkg `verrevcmp`: alternate non-digit runs (weighted per character) and digit runs (numeric)."""
    i = j = 0
    la, lb = len(a), len(b)
    while i < la or j < lb:
        first_diff = 0
        while (i < la and not a[i].isdigit()) or (j < lb and not b[j].isdigit()):
            ac = _order(a[i]) if i < la else 0
            bc = _order(b[j]) if j < lb else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < la and a[i] == "0":
            i += 1
        while j < lb and b[j] == "0":
            j += 1
        while i < la and a[i].isdigit() and j < lb and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < la and a[i].isdigit():
            return 1
        if j < lb and b[j].isdigit():
            return -1
        if first_diff:
            return -1 if first_diff < 0 else 1
    return 0


def vercmp(a: str, b: str) -> int:
    """-1 / 0 / +1: Debian version a compared to b (epoch, upstream, revision)."""
    e1, u1, r1 = _epoch_up_rev(a)
    e2, u2, r2 = _epoch_up_rev(b)
    if e1 != e2:
        return -1 if e1 < e2 else 1
    c = _cmp_upstream(u1, u2)
    if c:
        return c
    return _cmp_upstream(r1, r2)


def _lineage_conflict(inst: str, fixed: str) -> bool:
    """Is `fixed` a version of ANOTHER lineage that the installed version already embeds?

    Real case: samba CVEs are mapped onto the libldb2 binary with the bookworm-security
    fixed version "2:4.17.12+dfsg-0+deb12u4" (the samba SOURCE version), while the installed
    binary is "2:2.6.2+samba4.17.12+dfsg-0+deb12u4", which already carries that revision.
    vercmp says installed < fixed (2.6 < 4.17): a false positive.
    """
    _, inst_up, _ = _epoch_up_rev(inst)
    _, fixed_up, _ = _epoch_up_rev(fixed)
    # Only a conflict when the fixed upstream differs from the installed one AND is embedded in it;
    # same upstream means an ordinary update of the same package, and vercmp decides.
    return len(fixed_up) >= 6 and fixed_up != inst_up and fixed_up in inst_up
