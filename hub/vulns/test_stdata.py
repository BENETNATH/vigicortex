"""Tests de stdata.py — chargement + compaction du ST.

Utilise un fixture RÉEL extrait du JSON du Debian Security Tracker
(testdata/st_debian.json) : nginx, bash, samba, a2ps, un sous-ensemble kernel
(linux) et une entrée `undetermined` (adplug).
"""
from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stdata  # noqa: E402

FIXTURE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "testdata", "st_debian.json")
ST = json.load(open(FIXTURE))


def test_compact_keeps_requested_suite():
    c = stdata.compact_st(ST, ["bookworm"])
    r = c["nginx"]["CVE-2009-2629"]["bookworm"]
    assert r["status"] == "resolved"
    assert r["sec"] == "1.22.1-9+deb12u10"
    assert r["arc"] == "1.22.1-9+deb12u9"
    assert r["fver"] == "0.7.61-3"


def test_compact_drops_other_suites():
    c = stdata.compact_st(ST, ["bookworm"])
    per = c["nginx"]["CVE-2009-2629"]
    assert set(per) == {"bookworm"}  # forky/sid/trixie jetés


def test_compact_multiple_suites():
    c = stdata.compact_st(ST, ["bookworm", "trixie"])
    per = c["nginx"]["CVE-2009-2629"]
    assert set(per) == {"bookworm", "trixie"}


def test_compact_undetermined_preserved():
    c = stdata.compact_st(ST, ["bookworm"])
    r = c["adplug"]["CVE-2026-110875"]["bookworm"]
    assert r["status"] == "undetermined"
    assert r["sec"] is None


def test_compact_kernel_has_security_version():
    c = stdata.compact_st(ST, ["bookworm"])
    r = c["linux"]["CVE-2003-1604"]["bookworm"]
    assert r["status"] == "resolved"
    assert r["sec"] == "6.1.192-2"


# --- audit lot 2 : urgency + nodsa_reason dans le compact (HAUT-5/MOYEN-6) ---

def test_suite_rel_exposes_urgency():
    """audit HAUT-5 : _suite_rel expose l'urgency ST — la source de la
    severity (le ST ne porte pas de CVSS ; l'urgency est le jugement Debian)."""
    r = stdata._suite_rel(ST["nginx"]["CVE-2009-2629"]["releases"]["bookworm"],
                          "bookworm")
    assert r["urgency"] == "medium"
    r2 = stdata._suite_rel(ST["bash"]["CVE-2012-6711"]["releases"]["bookworm"],
                           "bookworm")
    assert r2["urgency"] == "not yet assigned"


def test_suite_rel_exposes_nodsa_reason():
    """audit MOYEN-6 : _suite_rel expose nodsa_reason (None si absent) — il
    distingue « Debian a décidé de ne pas corriger » (postponed/ignored)
    d'un simple « pas encore de DSA »."""
    r = stdata._suite_rel(ST["samba"]["CVE-2026-15779"]["releases"]["bookworm"],
                          "bookworm")
    assert r["nodsa_reason"] == "postponed"
    r2 = stdata._suite_rel(ST["samba"]["CVE-2026-58218"]["releases"]["bookworm"],
                           "bookworm")
    assert r2["nodsa_reason"] is None
