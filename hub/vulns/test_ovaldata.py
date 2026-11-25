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


# Arborescences de critères (durcissement du parseur) : le fixture couvre
# les structures que l'on trouve dans le OVAL réel d'Ubuntu —
#   A : AND( NOT(critère version), critère version )  → seul le positif compte
#   B : OR( version pkg-b1, version pkg-b2 )          → les deux branches
#   C : AND( NOT(OR(c1, c2)), critère positif )       → c1/c2 inversés
#   D : AND( NOT(present SANS state), version<fix )   → le pattern Ubuntu réel
#   E : ref CVE + <criteria> imbriqué hors racine     → omis (seul le
#       <criteria> ENFANT DIRECT de la definition est la racine de l'arbre)
FIXTURE_TREE = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
  <definitions>
    <definition id="oval:t:def:and" class="patch" version="1">
      <metadata><title>and</title>
        <reference source="CVE" ref_id="CVE-AND-1"/></metadata>
      <criteria operator="AND">
        <criterion test_ref="oval:t:tst:negA" negate="true"
                   comment="not (version &lt; fix)"/>
        <criterion test_ref="oval:t:tst:vA" comment="version &lt; fixA"/>
      </criteria>
    </definition>
    <definition id="oval:t:def:or" class="patch" version="1">
      <metadata><title>or</title>
        <reference source="CVE" ref_id="CVE-OR-1"/></metadata>
      <criteria operator="OR">
        <criterion test_ref="oval:t:tst:vB1"/>
        <criterion test_ref="oval:t:tst:vB2"/>
      </criteria>
    </definition>
    <definition id="oval:t:def:negor" class="patch" version="1">
      <metadata><title>negor</title>
        <reference source="CVE" ref_id="CVE-NEG-1"/></metadata>
      <criteria operator="AND">
        <criteria negate="true" operator="OR">
          <criterion test_ref="oval:t:tst:vC1"/>
          <criterion test_ref="oval:t:tst:vC2"/>
        </criteria>
        <criterion test_ref="oval:t:tst:vC3"/>
      </criteria>
    </definition>
    <definition id="oval:t:def:ubu" class="patch" version="1">
      <metadata><title>ubuntu pattern</title>
        <reference source="CVE" ref_id="CVE-UBU-1"/></metadata>
      <criteria operator="AND">
        <criterion test_ref="oval:t:tst:nopres" negate="true"
                   comment="package not installed"/>
        <criterion test_ref="oval:t:tst:vD" comment="version &lt; fix"/>
      </criteria>
    </definition>
    <definition id="oval:t:def:noroot" class="patch" version="1">
      <metadata><title>no root criteria</title>
        <reference source="CVE" ref_id="CVE-NOCT-1"/></metadata>
      <platforms><platform><criteria><criterion test_ref="oval:t:tst:vE"/></criteria></platform></platforms>
    </definition>
  </definitions>
  <tests>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:negA" version="1">
      <object object_ref="oval:t:obj:negA"/><state state_ref="oval:t:ste:negA"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:vA" version="1">
      <object object_ref="oval:t:obj:a"/><state state_ref="oval:t:ste:a"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:vB1" version="1">
      <object object_ref="oval:t:obj:b1"/><state state_ref="oval:t:ste:b1"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:vB2" version="1">
      <object object_ref="oval:t:obj:b2"/><state state_ref="oval:t:ste:b2"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:vC1" version="1">
      <object object_ref="oval:t:obj:c1"/><state state_ref="oval:t:ste:c1"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:vC2" version="1">
      <object object_ref="oval:t:obj:c2"/><state state_ref="oval:t:ste:c2"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:vC3" version="1">
      <object object_ref="oval:t:obj:c3"/><state state_ref="oval:t:ste:c3"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:nopres" version="1">
      <object object_ref="oval:t:obj:nopres"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:vD" version="1">
      <object object_ref="oval:t:obj:d"/><state state_ref="oval:t:ste:d"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:vE" version="1">
      <object object_ref="oval:t:obj:e"/><state state_ref="oval:t:ste:e"/></dpkginfo_test>
  </tests>
  <objects>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:negA" version="1"><name var_ref="oval:t:var:ga"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:a" version="1"><name var_ref="oval:t:var:a"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:b1" version="1"><name var_ref="oval:t:var:b1"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:b2" version="1"><name var_ref="oval:t:var:b2"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:c1" version="1"><name var_ref="oval:t:var:c1"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:c2" version="1"><name var_ref="oval:t:var:c2"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:c3" version="1"><name var_ref="oval:t:var:c3"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:nopres" version="1"><name>nopres</name></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:d" version="1"><name var_ref="oval:t:var:d"/></dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:e" version="1"><name var_ref="oval:t:var:e"/></dpkginfo_object>
  </objects>
  <states>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:negA" version="1">
      <evr datatype="debian_evr_string" operation="less than">9.9.9</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:a" version="1">
      <evr datatype="debian_evr_string" operation="less than">1.0.0</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:b1" version="1">
      <evr datatype="debian_evr_string" operation="less than">2.0.0</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:b2" version="1">
      <evr datatype="debian_evr_string" operation="less than">3.0.0</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:c1" version="1">
      <evr datatype="debian_evr_string" operation="less than">4.0.0</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:c2" version="1">
      <evr datatype="debian_evr_string" operation="less than">5.0.0</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:c3" version="1">
      <evr datatype="debian_evr_string" operation="less than">6.0.0</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:d" version="1">
      <evr datatype="debian_evr_string" operation="less than">7.0.0</evr></dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:e" version="1">
      <evr datatype="debian_evr_string" operation="less than">8.0.0</evr></dpkginfo_state>
  </states>
  <variables>
    <constant_variable id="oval:t:var:ga" datatype="string"><value>ghost-a</value></constant_variable>
    <constant_variable id="oval:t:var:a" datatype="string"><value>real-a</value></constant_variable>
    <constant_variable id="oval:t:var:b1" datatype="string"><value>pkg-b1</value></constant_variable>
    <constant_variable id="oval:t:var:b2" datatype="string"><value>pkg-b2</value></constant_variable>
    <constant_variable id="oval:t:var:c1" datatype="string"><value>pkg-c1</value></constant_variable>
    <constant_variable id="oval:t:var:c2" datatype="string"><value>pkg-c2</value></constant_variable>
    <constant_variable id="oval:t:var:c3" datatype="string"><value>pkg-c3</value></constant_variable>
    <constant_variable id="oval:t:var:d" datatype="string"><value>pkg-d</value></constant_variable>
    <constant_variable id="oval:t:var:e" datatype="string"><value>pkg-e</value></constant_variable>
  </variables>
</oval_definitions>
"""


def _root_tree():
    return ET.fromstring(FIXTURE_TREE)


def test_parse_oval_tree_and_or_negate():
    """Durcissement du parseur : AND/OR/negate sont évalués (plus
    d'aplatissement aveugle des critères)."""
    compact = ovaldata.parse_oval_tree(_root_tree(), "noble")
    # AND : la feuille positive est conservée, la négative est exclue
    # (ghost-a a un state valide : c'est la négation qui l'exclut, pas le
    # parsing).
    assert compact["real-a"]["CVE-AND-1"]["noble"]["sec"] == "1.0.0"
    assert "ghost-a" not in compact
    # OR : les deux branches sont des conditions valides
    assert compact["pkg-b1"]["CVE-OR-1"]["noble"]["sec"] == "2.0.0"
    assert compact["pkg-b2"]["CVE-OR-1"]["noble"]["sec"] == "3.0.0"
    # NOT(OR(c1, c2)) : les deux feuilles sont inversées — seule la feuille
    # positive de l'AND parent reste.
    assert compact["pkg-c3"]["CVE-NEG-1"]["noble"]["sec"] == "6.0.0"
    assert "pkg-c1" not in compact and "pkg-c2" not in compact
    # Pattern Ubuntu réel : AND( NOT(present SANS state), version < fix )
    assert compact["pkg-d"]["CVE-UBU-1"]["noble"]["sec"] == "7.0.0"
    assert "nopres" not in compact
    # Definition sans <criteria> racine : les critères imbriqués ailleurs
    # (platforms) ne comptent pas.
    assert "pkg-e" not in compact


# Audit (24/11) : un avis USN regroupe PLUSIEURS CVE (plusieurs
# <reference source="CVE">) et peut tester PLUSIEURS paquets dans la même
# variable (plusieurs <value>) — le parseur doit tout porter.
FIXTURE_USN = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
  <definitions>
    <definition id="oval:t:def:usn" class="patch" version="1">
      <metadata><title>usn multi</title>
        <reference source="CVE" ref_id="CVE-USN-B"/>
        <reference source="CVE" ref_id="CVE-USN-A"/>
        <reference source="CVE" ref_id="CVE-USN-B"/>
      </metadata>
      <criteria operator="AND">
        <criterion test_ref="oval:t:tst:multi"/>
      </criteria>
    </definition>
    <definition id="oval:t:def:single" class="patch" version="1">
      <metadata><title>single</title>
        <reference source="CVE" ref_id="CVE-SINGLE-1"/>
      </metadata>
      <criteria operator="AND">
        <criterion test_ref="oval:t:tst:single"/>
      </criteria>
    </definition>
  </definitions>
  <tests>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:multi" version="1">
      <object object_ref="oval:t:obj:multi"/><state state_ref="oval:t:ste:multi"/></dpkginfo_test>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:single" version="1">
      <object object_ref="oval:t:obj:single"/><state state_ref="oval:t:ste:single"/></dpkginfo_test>
  </tests>
  <objects>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:multi" comment="two packages">
      <name var_ref="oval:t:var:twopkgs"/>
    </dpkginfo_object>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:single" comment="one package">
      <name var_ref="oval:t:var:onepkg"/>
    </dpkginfo_object>
  </objects>
  <states>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:multi" version="1">
      <evr datatype="debian_evr_string" operation="less than">9.9.9</evr>
    </dpkginfo_state>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:single" version="1">
      <evr datatype="debian_evr_string" operation="less than">8.8.8</evr>
    </dpkginfo_state>
  </states>
  <variables>
    <constant_variable id="oval:t:var:twopkgs" datatype="string">
      <value>libfoo1</value>
      <value>libfoo2</value>
    </constant_variable>
    <constant_variable id="oval:t:var:onepkg" datatype="string">
      <value>bar</value>
    </constant_variable>
  </variables>
</oval_definitions>
"""


def test_parse_oval_tree_multi_cve_multi_value():
    """Audit (24/11) : USN multi-CVE + variable multi-paquets."""
    compact = ovaldata.parse_oval_tree(ET.fromstring(FIXTURE_USN), "noble")
    # Les DEUX CVE de l'avis sont retenues (et la référence dupliquée n'est
    # pas comptée deux fois : un seul niveau par couple (cve, codename)).
    assert set(compact["libfoo1"].keys()) == {"CVE-USN-A", "CVE-USN-B"}
    assert set(compact["libfoo2"].keys()) == {"CVE-USN-A", "CVE-USN-B"}
    assert compact["libfoo1"]["CVE-USN-A"]["noble"]["sec"] == "9.9.9"
    assert compact["libfoo2"]["CVE-USN-B"]["noble"]["sec"] == "9.9.9"
    # Variable à une seule valeur : comportement inchangé.
    assert compact["bar"]["CVE-SINGLE-1"]["noble"]["sec"] == "8.8.8"
    assert "libfoo1" in compact and "libfoo2" in compact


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
    import pytest
    real = os.environ.get("VIGICORTEX_TEST_OVAL_FILE", "")
    if not real or not os.path.exists(real):
        pytest.skip("OVAL local absent (VIGICORTEX_TEST_OVAL_FILE — test d'intégration local)")
    root = ET.parse(real).getroot()
    t0 = time.time()
    compact = ovaldata.parse_oval_tree(root, "noble")
    dt = time.time() - t0
    assert len(compact) >= 300  # des centaines de paquets
    assert compact["curl"]["CVE-2024-2004"]["noble"]["sec"] == "8.5.0-2ubuntu10.1"
    print(f"\n[integration] OVAL noble : {len(compact)} paquets en {dt:.1f}s")
