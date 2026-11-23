"""Tests de ovaldata.py — couche données Ubuntu OVAL (fetch/parse/swap/veille).

Unit tests hors réseau (fetch injecté, fixture XML) + un test d'intégration sur
le VRAI OVAL noble (50 Mo, SKIP si le fichier local n'est pas présent).
"""
from __future__ import annotations

import json
import os
import sys
import time
import xml.etree.ElementTree as ET

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ovaldata  # noqa: E402

# OVAL minimal : 2 vulns (curl, libssl3) + 1 check OS (pas de ref CVE → omise).
# Le nom du paquet est dans une VARIABLE (var_ref), pas inline — cas réel.
FIXTURE = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
  <definitions>
    <definition id="oval:t:def:1" class="patch" version="1">
      <metadata><title>CVE-2024-2004 in curl</title>
        <reference source="CVE" ref_id="CVE-2024-2004"/>
        <severity value="high"/></metadata>
      <criteria><criterion test_ref="oval:t:tst:1"/></criteria>
    </definition>
    <definition id="oval:t:def:2" class="patch" version="1">
      <metadata><title>CVE-2023-38545 in openssl</title>
        <reference source="CVE" ref_id="CVE-2023-38545"/></metadata>
      <criteria><criterion test_ref="oval:t:tst:2"/></criteria>
    </definition>
    <definition id="oval:t:def:0" class="inventory" version="1">
      <metadata><title>OS check (pas de CVE)</title></metadata>
      <criteria><criterion test_ref="oval:t:tst:0"/></criteria>
    </definition>
  </definitions>
  <tests>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:1" version="1">
      <object object_ref="oval:t:obj:1"/><state state_ref="oval:t:ste:1"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:2" version="1">
      <object object_ref="oval:t:obj:2"/><state state_ref="oval:t:ste:2"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:0" version="1">
      <object object_ref="oval:t:obj:0"/><state state_ref="oval:t:ste:0"/></dpkginfo_test>
  </tests>
  <objects>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:1" version="1"><name var_ref="oval:t:var:1"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:2" version="1"><name var_ref="oval:t:var:2"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:0" version="1"><name var_ref="oval:t:var:0"/></dpkginfo_object>
  </objects>
  <states>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:1" version="1">
      <evr datatype="debian_evr_string" operation="less than">8.5.0-2ubuntu10.1</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:2" version="1">
      <evr datatype="debian_evr_string" operation="less than">3.0.2-0ubuntu1.9</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:0" version="1">
      <evr datatype="debian_evr_string" operation="less than">24.04</evr></dpkginfo_state>
  </states>
  <variables>
    <constant_variable id="oval:t:var:1" datatype="string"><value>curl</value></constant_variable>
    <constant_variable id="oval:t:var:2" datatype="string"><value>libssl3</value></constant_variable>
    <constant_variable id="oval:t:var:0" datatype="string"><value>ubuntu-standard</value></constant_variable>
  </variables>
</oval_definitions>
"""


def _root():
    return ET.fromstring(FIXTURE)


def test_parse_oval_tree_basic(tmp_path):
    compact = ovaldata.parse_oval_tree(_root(), "noble")
    # Le check OS (pas de ref CVE) est omis ; seuls curl + libssl3 restent.
    assert set(compact) == {"curl", "libssl3"}
    assert compact["curl"]["CVE-2024-2004"]["noble"]["sec"] == "8.5.0-2ubuntu10.1"
    assert compact["libssl3"]["CVE-2023-38545"]["noble"]["sec"] == "3.0.2-0ubuntu1.9"


def test_parse_oval_tree_severity():
    """audit HAUT-5 : le `<severity>` du `<metadata>` OVAL est porté dans le
    compact ({sec, sev}) ; une definition SANS `<severity>` (et les caches
    anciens déjà écrits) reste back-compatible : {sec} seul, pas de clé sev."""
    compact = ovaldata.parse_oval_tree(_root(), "noble")
    assert compact["curl"]["CVE-2024-2004"]["noble"] == \
        {"sec": "8.5.0-2ubuntu10.1", "sev": "high"}
    assert "sev" not in compact["libssl3"]["CVE-2023-38545"]["noble"]


def test_refresh_writes_compact_and_meta(tmp_path):
    d = str(tmp_path)
    r = ovaldata.refresh(d, "noble", fetch=lambda _c: _root())
    assert r["status"] == "refreshed" and r["packages"] == 2
    compact = json.load(open(ovaldata.oval_path(d, "noble")))
    assert set(compact) == {"curl", "libssl3"}
    # swap atomique : aucun .tmp résiduel
    cve_dir = os.path.join(d, "_cve")
    assert not [f for f in os.listdir(cve_dir) if f.endswith(".tmp")]


def test_refresh_fresh_no_fetch(tmp_path):
    d = str(tmp_path)
    calls = []
    fetch = lambda _c: (calls.append(1), _root())[1]
    ovaldata.refresh(d, "noble", fetch=fetch)
    r = ovaldata.refresh(d, "noble", fetch=fetch)
    assert r["status"] == "fresh"
    assert len(calls) == 1  # le 2e refresh ne re-fetch PAS


def test_refresh_error_keeps_existing_cache(tmp_path):
    d = str(tmp_path)
    ovaldata.refresh(d, "noble", fetch=lambda _c: _root())
    good = ovaldata.oval_path(d, "noble")
    old = time.time() - 10 * ovaldata.DEFAULT_MAX_AGE_S
    os.utime(good, (old, old))

    def boom(_c):
        raise OSError("réseau mort")

    r = ovaldata.refresh(d, "noble", fetch=boom)
    assert r["status"] == "error" and r["stale"] is True
    # le cache existant reste (stale mais servi)
    age = ovaldata.age_s(d, "noble")
    assert age is not None and age > 9 * ovaldata.DEFAULT_MAX_AGE_S
    assert ovaldata.load_oval(d, "noble") is not None


def test_refresh_unknown_codename(tmp_path):
    d = str(tmp_path)
    r = ovaldata.refresh(d, "mantic", fetch=lambda _c: _root())
    assert r["status"] == "error" and "inconnu" in r["error"]


def test_age_and_load(tmp_path):
    d = str(tmp_path)
    assert ovaldata.age_s(d, "noble") is None
    assert ovaldata.load_oval(d, "noble") is None
    ovaldata.refresh(d, "noble", fetch=lambda _c: _root())
    assert ovaldata.is_fresh(d, "noble") is True
    assert ovaldata.load_oval(d, "noble") is not None


def test_integration_real_oval():
    """Parse le VRAI OVAL noble (50 Mo) : le compact porte curl + libssl3,
    avec des versions de correction réelles. SKIP si pas de fichier local."""
    real = "/data/hermes-home/cache/scratch/noble.oval.xml"
    if not os.path.exists(real):
        import pytest
        pytest.skip("OVAL local absent (test d'intégration local)")
    root = ET.parse(real).getroot()
    t0 = time.time()
    compact = ovaldata.parse_oval_tree(root, "noble")
    dt = time.time() - t0
    assert len(compact) >= 300  # des centaines de paquets
    assert compact["curl"]["CVE-2024-2004"]["noble"]["sec"] == "8.5.0-2ubuntu10.1"
    print(f"\n[integration] OVAL noble : {len(compact)} paquets en {dt:.1f}s")
