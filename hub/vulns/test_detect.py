"""Tests du job de détection CVE côté hub (detect.py).

Couvre :
- resolve_family (ID, ID_LIKE, inconnu),
- build_scan_result (schéma ScanResult Vuls, clés du map packages, kernel),
- détection de bout en bout contre un SERVEUR VULS FACTICE (http.server) :
  vuls.latest.json écrit au schéma normalisé, ts écrit uniquement au changment,
- statut no-inventory / unsupported-os / server-error (+ code retour main).
"""
from __future__ import annotations

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import detect  # noqa: E402


class _StubVuls(BaseHTTPRequestHandler):
    """Reçoit le ScanResult, renvoie un résultat enrichi pré-fabriqué.
    Enregistre le dernier body reçu pour vérification."""
    received: list[dict] = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        type(self).received.append(body)
        assert self.path == "/vuls", f"chemin inattendu : {self.path}"
        enriched = dict(body)  # le serveur "remplit" le ScanResult
        enriched["scannedCves"] = {
            "CVE-2026-0001": {
                "cveID": "CVE-2026-0001",
                "cveContents": {
                    "nvd": [{"cvss3Score": 9.8, "cvss3Severity": "Critical"}],
                },
                "affectedPackages": [
                    {"name": "bash", "notFixedYet": False, "fixState": ""}
                ],
            }
        }
        payload = json.dumps(enriched).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: object) -> None:  # silencieux
        pass


def _start_stub():
    srv = HTTPServer(("127.0.0.1", 0), _StubVuls)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def _inventory(os_id="debian", id_like=""):
    return {
        "host": "host-a",
        "os": {"name": "Debian GNU/Linux 12 (bookworm)", "id": os_id,
               "id_like": id_like, "version": "12",
               "kernel": "6.1.0-37-amd64", "arch": "x86_64"},
        "packages": [
            # source == binaire (cas courant)
            {"name": "bash", "version": "5.2-2+deb12u1",
             "source": "bash", "srcversion": "5.2-2+deb12u1"},
            {"name": "coreutils", "version": "9.1-1",
             "source": "coreutils", "srcversion": "9.1-1"},
            # source multi-binaires (openssl → openssl + libssl3)
            {"name": "openssl", "version": "3.0.15-1~deb12u2",
             "source": "openssl", "srcversion": "3.0.15-1~deb12u2"},
            {"name": "libssl3", "version": "3.0.15-1~deb12u2",
             "source": "openssl", "srcversion": "3.0.15-1~deb12u2"},
            # epoch dans la version (zlib)
            {"name": "zlib1g", "version": "1:1.3.dfsg-1",
             "source": "zlib", "srcversion": "1:1.3.dfsg-1"},
        ],
    }


def test_resolve_family():
    assert detect.resolve_family("debian", "") == "debian"
    assert detect.resolve_family("ubuntu", "") == "ubuntu"
    assert detect.resolve_family("almalinux", "rhel fedora") == "alma"
    assert detect.resolve_family("linuxmint", "ubuntu debian") == "ubuntu"
    assert detect.resolve_family("sles", "suse") == "suse.linux.enterprise.server"
    assert detect.resolve_family("unknown-distro", "non-connue") is None
    assert detect.resolve_family(None, None) is None


def test_build_scan_result_shape():
    scan = detect.build_scan_result("host-a", _inventory())
    assert scan["jsonVersion"] == 4
    assert scan["family"] == "debian"
    assert scan["release"] == "12"
    assert scan["serverName"] == "host-a"
    assert scan["runningKernel"]["release"] == "6.1.0-37-amd64"
    assert scan["packages"]["bash"]["version"] == "5.2-2+deb12u1"
    assert set(scan["packages"]) == {"bash", "coreutils", "openssl", "libssl3", "zlib1g"}
    assert scan["packages"]["bash"]["release"] == ""  # debian : version incl. révision
    assert scan["scannedCves"] == {}
    # srcPackages : le mapping binaire→source EST le contrat de détection
    # Debian/Ubuntu (données keyées par paquet source — sans lui, 0 CVE
    # toujours). openssl regroupe ses deux binaires.
    src = scan["srcPackages"]
    assert set(src) == {"bash", "coreutils", "openssl", "zlib"}
    assert src["openssl"]["binaryNames"] == ["openssl", "libssl3"]
    assert src["openssl"]["version"] == "3.0.15-1~deb12u2"
    assert src["zlib"]["binaryNames"] == ["zlib1g"]
    # contrat sécurité : tout binaryNames est un binaire installé
    for entry in src.values():
        for bn in entry["binaryNames"]:
            assert bn in scan["packages"]


def test_build_scan_result_legacy_payload_no_sources():
    """Payload ancien (sans source/srcversion) : scan valide, pas de
    srcPackages (détection Debian dégradée — le collector mis à jour
    résout le problème au prochain push)."""
    inv = _inventory()
    for p in inv["packages"]:
        p.pop("source", None)
        p.pop("srcversion", None)
    scan = detect.build_scan_result("host-a", inv)
    assert scan is not None
    assert "srcPackages" not in scan
    assert len(scan["packages"]) == 5


def test_build_scan_result_unsupported_os():
    assert detect.build_scan_result("h", _inventory(os_id="plan9")) is None


def test_is_kernel_source():
    assert detect._is_kernel_source("debian", "linux")
    assert detect._is_kernel_source("debian", "linux-signed-amd64")
    assert detect._is_kernel_source("debian", "linux-6.1")
    assert not detect._is_kernel_source("debian", "linux-kernel-headers")
    assert not detect._is_kernel_source("debian", "linuxcve2")
    assert detect._is_kernel_source("ubuntu", "linux")
    assert detect._is_kernel_source("ubuntu", "linux-nvidia")
    assert detect._is_kernel_source("ubuntu", "linux-hwe-24.04")
    assert not detect._is_kernel_source("ubuntu", "linux-cve")
    assert not detect._is_kernel_source("redhat", "linux")


def test_kernel_filter_running_only():
    """Filtre noyau (règle Vuls) : la source kernel ne garde que les
    binaires du kernel courant ; les anciens kernels installés sortent du
    scan (ni dans srcPackages, ni dans packages)."""
    inv = _inventory()
    inv["os"]["kernel"] = "6.1.0-37-amd64"
    inv["packages"] += [
        {"name": "linux-image-6.1.0-37-amd64", "version": "6.1.0-37",
         "source": "linux", "srcversion": "6.1.92-1"},
        {"name": "linux-headers-6.1.0-37-amd64", "version": "6.1.0-37",
         "source": "linux", "srcversion": "6.1.92-1"},
        {"name": "linux-image-6.1.0-15-amd64", "version": "6.1.0-15",
         "source": "linux", "srcversion": "6.1.21-1"},
        {"name": "linux-modules-6.1.0-37-amd64", "version": "6.1.0-37",
         "source": "linux", "srcversion": "6.1.92-1"},
    ]
    scan = detect.build_scan_result("host-a", inv)
    src = scan["srcPackages"]["linux"]
    assert src["binaryNames"] == ["linux-image-6.1.0-37-amd64", "linux-headers-6.1.0-37-amd64"]
    # ancien kernel + modules : absents de srcPackages ET de packages
    assert "linux-image-6.1.0-15-amd64" not in scan["packages"]
    assert "linux-modules-6.1.0-37-amd64" not in scan["packages"]
    assert "linux-image-6.1.0-15-amd64" not in str(src)
    # source kernel sans binaire du kernel courant → retirée entièrement
    inv2 = _inventory()
    inv2["os"]["kernel"] = "6.9.0-999-custom"
    inv2["packages"] += [
        {"name": "linux-image-6.1.0-37-amd64", "version": "6.1.0-37",
         "source": "linux", "srcversion": "6.1.92-1"},
    ]
    scan2 = detect.build_scan_result("host-a", inv2)
    assert "linux" not in scan2["srcPackages"]
    assert "linux-image-6.1.0-37-amd64" not in scan2["packages"]


def test_detect_host_end_to_end(tmp_path):
    srv, url = _start_stub()
    _StubVuls.received = []
    host_dir = tmp_path / "data" / "host-a"
    host_dir.mkdir(parents=True)
    with open(host_dir / "packages.latest.json", "w") as f:
        json.dump(_inventory(), f)
    try:
        r = detect.detect_host("host-a", str(host_dir), url, 30)
    finally:
        srv.shutdown()
    assert r["status"] == "ok", r
    assert r["changed"] is True
    assert r["vulns"] == 1
    # ScanResult bien formé reçu par le serveur
    sent = _StubVuls.received[0]
    assert sent["family"] == "debian" and sent["serverName"] == "host-a"
    # vuls.latest.json au schéma normalisé (ce que lit le digest)
    latest = json.load(open(host_dir / "vuls.latest.json"))
    assert isinstance(latest, dict)
    assert latest["host"] == "host-a"
    assert latest["vulns"][0]["id"] == "CVE-2026-0001"
    assert latest["vulns"][0]["severity"] == "critical"
    assert latest["vulns"][0]["package"] == "bash"
    assert latest["vulns"][0]["installed"] == "5.2-2+deb12u1"
    ts_files = [f for f in os.listdir(host_dir) if f.startswith("vuls-") and f.endswith(".json")]
    assert len(ts_files) == 1  # un fichier horodaté (le 1er run change tout)

    # 2e run : pas de changement → pas de NOUVEAU fichier ts
    srv2, url2 = _start_stub()
    try:
        r2 = detect.detect_host("host-a", str(host_dir), url2, 30)
    finally:
        srv2.shutdown()
    assert r2["status"] == "ok" and r2["changed"] is False
    ts_files = [f for f in os.listdir(host_dir) if f.startswith("vuls-") and f.endswith(".json")]
    assert len(ts_files) == 1


def test_detect_host_no_inventory(tmp_path):
    host_dir = tmp_path / "data" / "host-b"
    host_dir.mkdir(parents=True)
    r = detect.detect_host("host-b", str(host_dir), "http://127.0.0.1:1", 5)
    assert r == {"host": "host-b", "status": "no-inventory"}


def test_detect_host_unsupported_os(tmp_path):
    host_dir = tmp_path / "data" / "host-c"
    host_dir.mkdir(parents=True)
    with open(host_dir / "packages.latest.json", "w") as f:
        json.dump(_inventory(os_id="plan9"), f)
    r = detect.detect_host("host-c", str(host_dir), "http://127.0.0.1:1", 5)
    assert r["status"] == "unsupported-os" and r["os_id"] == "plan9"


def test_detect_host_server_error(tmp_path):
    host_dir = tmp_path / "data" / "host-d"
    host_dir.mkdir(parents=True)
    with open(host_dir / "packages.latest.json", "w") as f:
        json.dump(_inventory(), f)
    r = detect.detect_host("host-d", str(host_dir), "http://127.0.0.1:1", 5)
    assert r["status"] == "server-error"
    # aucune donnée écrite
    assert not (host_dir / "vuls.latest.json").exists()


def test_main_exit_codes(tmp_path, capsys):
    data = tmp_path / "data"
    (data / "host-a").mkdir(parents=True)
    with open(data / "host-a" / "packages.latest.json", "w") as f:
        json.dump(_inventory(), f)
    # serveur injoignable → code 1 (le timer relancera)
    rc = detect.main(["--data-dir", str(data), "--vuls-url", "http://127.0.0.1:1", "--timeout", "5"])
    assert rc == 1
    out = json.loads(capsys.readouterr().out)
    assert out["results"][0]["status"] == "server-error"
    # sans inventaire → code 0 (rien de cassé)
    rc2 = detect.main(["--data-dir", str(tmp_path / "empty"), "--vuls-url", "http://127.0.0.1:1"])
    assert rc2 == 0


# --- Moteurs natif / shadow + scan-on-change (tâches 2-3, spec D25) ----------

ST_COMPACT = {
    "nginx": {"CVE-2024-50001": {"bookworm": {
        "status": "resolved", "sec": "1.25.3-1", "arc": "all", "fver": ""}}},
    "bash": {"CVE-2025-49576": {"bookworm": {
        "status": "resolved", "sec": "5.2.37-2", "arc": "all",
        "fver": "5.2.37-2"}}},
}

# Dataset v2 : une NOUVELLE CVE est publiée pour bash (refresh du ST) —
# packages.latest.json reste inchangé (bash toujours 5.1-2 < 5.2.38-1).
ST_COMPACT_V2 = dict(ST_COMPACT)
ST_COMPACT_V2 = {
    "nginx": ST_COMPACT["nginx"],
    "bash": dict(ST_COMPACT["bash"]) | {
        "CVE-2025-99999": {"bookworm": {
            "status": "open", "sec": "5.2.38-1", "arc": "all",
            "fver": "5.2.38-1"}},
    },
}

PAYLOAD_12 = {
    "os": {"name": "Debian GNU/Linux", "id": "debian", "version": "12",
           "kernel": "6.1.0-21"},
    "packages": [
        {"name": "nginx", "version": "1.22.1-1+deb12u1", "arch": "amd64",
         "source": "nginx", "srcversion": "1.22.1-1+deb12u1"},
        {"name": "bash", "version": "5.1-2", "arch": "amd64",
         "source": "bash", "srcversion": "5.1-2"},
    ],
}


def _host_with_st(payload, tmp_path, st_compact):
    """host_dir + inventory + ST compact (pour les tests moteur natif)."""
    host_dir = tmp_path / "data" / "host-a"
    host_dir.mkdir(parents=True)
    with open(host_dir / "packages.latest.json", "w") as f:
        json.dump(payload, f)
    cve_dir = tmp_path / "data" / "_cve"
    cve_dir.mkdir(parents=True)
    with open(cve_dir / "st.json", "w") as f:
        json.dump(st_compact, f)
    return host_dir


def test_engine_native_writes_vuls_latest(tmp_path):
    host_dir = _host_with_st(PAYLOAD_12, tmp_path, ST_COMPACT)
    # Le match natif est local : aucune URL Vuls valide n'est requise.
    r = detect.detect_host("host-a", str(host_dir), "http://127.0.0.1:1", 30,
                           engine="native")
    assert r["status"] == "ok"
    assert r["engine"] == "native"
    assert r["vulns"] == 2  # nginx + bash, tous deux < fix
    latest = json.loads((host_dir / "vuls.latest.json").read_text())
    assert latest["host"] == "host-a"
    classes = {v["id"]: v["classification"] for v in latest["vulns"]}
    assert classes["CVE-2024-50001"] == "update-available"
    assert classes["CVE-2025-49576"] == "update-available"
    assert all("fixedState" in v for v in latest["vulns"])  # compat schéma


def test_native_rematches_on_data_change_packages_unchanged(tmp_path):
    """Le scan-on-change ne saute QUE le POST Vuls coûteux : le match natif
    est cheap et re-couru à CHAQUE run. Une NOUVELLE CVE publiée (refresh du
    dataset ST/OVAL) est donc détectée même si packages.latest.json n'a PAS
    changé — pas de faux négatif (validation E2E, spec D25)."""
    host_dir = _host_with_st(PAYLOAD_12, tmp_path, ST_COMPACT)
    data_dir = str(host_dir.parent)
    st_json = os.path.join(data_dir, "_cve", "st.json")
    # Run 1 : dataset v1 → 2 vulns (nginx + bash), packages.latest.json écrit.
    r1 = detect.detect_host("host-a", str(host_dir), "http://127.0.0.1:1", 30,
                            engine="native")
    assert r1["status"] == "ok" and r1["vulns"] == 2
    inv_before = (host_dir / "packages.latest.json").read_text()
    # Refresh du dataset (nouvelle CVE pour bash) — inventaire INTACT.
    with open(st_json, "w") as f:
        json.dump(ST_COMPACT_V2, f)
    assert (host_dir / "packages.latest.json").read_text() == inv_before
    # Run 2 : même inventaire, dataset v2 → la nouvelle CVE est bien vue.
    r2 = detect.detect_host("host-a", str(host_dir), "http://127.0.0.1:1", 30,
                           engine="native")
    assert r2["vulns"] == 3  # la nouvelle CVE-2025-99999 est détectée
    assert r2["changed"]    # le contenu a changé → snapshot change-only écrit
    latest = json.loads((host_dir / "vuls.latest.json").read_text())
    assert "CVE-2025-99999" in {v["id"] for v in latest["vulns"]}


def test_engine_shadow_writes_both_files(tmp_path):
    host_dir = _host_with_st(PAYLOAD_12, tmp_path, ST_COMPACT)
    srv, url = _start_stub()
    try:
        r = detect.detect_host("host-a", str(host_dir), url, 30, engine="shadow")
    finally:
        srv.shutdown()
    assert r["status"] == "ok"
    assert r["note"] == "scanned"
    assert (host_dir / "vuls.latest.json").exists()  # Vuls (consommé)
    shadow = json.loads((host_dir / "vuls-native-shadow.json").read_text())
    assert len(shadow["vulns"]) == 2  # natif : nginx + bash (kernel absent du fixture)


def test_scan_on_change_skips_repost(tmp_path):
    host_dir = _host_with_st(PAYLOAD_12, tmp_path, ST_COMPACT)
    srv, url = _start_stub()
    r1 = detect.detect_host("host-a", str(host_dir), url, 30)
    assert r1["note"] == "scanned"
    srv.shutdown()
    # 2e run : inventaire inchangé → le POST Vuls est sauté (l'URL morte n'est
    # pas contactée, car on réutilise le résultat précédent).
    r2 = detect.detect_host("host-a", str(host_dir), "http://127.0.0.1:1", 30)
    assert r2["status"] == "ok"
    assert r2["note"] == "reused"
    assert r2["changed"] is False


def test_engine_native_ubuntu(tmp_path):
    import xml.etree.ElementTree as ET
    import ovaldata  # noqa: F401 (vérif import)
    host_dir = tmp_path / "data" / "host-b"
    host_dir.mkdir(parents=True)
    payload = {
        "os": {"name": "Ubuntu", "id": "ubuntu", "version": "24.04",
               "kernel": "6.8.0-40-generic"},
        "packages": [{"name": "curl", "version": "8.5.0-2ubuntu10.0",
                      "arch": "amd64"}],
    }
    with open(host_dir / "packages.latest.json", "w") as f:
        json.dump(payload, f)
    cve_dir = tmp_path / "data" / "_cve"
    cve_dir.mkdir(parents=True)
    oval = {"curl": {"CVE-2024-2004": {"noble": {"sec": "8.5.0-2ubuntu10.1"}}}}
    with open(cve_dir / "oval_noble.json", "w") as f:
        json.dump(oval, f)
    r = detect.detect_host("host-b", str(host_dir), "http://127.0.0.1:1", 30,
                           engine="native")
    assert r["status"] == "ok" and r["engine"] == "native"
    assert r["vulns"] == 1
    latest = json.loads((host_dir / "vuls.latest.json").read_text())
    assert latest["vulns"][0]["id"] == "CVE-2024-2004"
    assert latest["vulns"][0]["classification"] == "update-available"


_OVAL_MIN = """<?xml version="1.0"?>
<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5">
  <definitions>
    <definition id="oval:t:def:1" class="patch" version="1">
      <metadata><title>t</title><reference source="CVE" ref_id="CVE-1"/></metadata>
      <criteria><criterion test_ref="oval:t:tst:1"/></criteria>
    </definition>
  </definitions>
  <tests>
    <dpkginfo_test xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                   id="oval:t:tst:1" version="1">
      <object object_ref="oval:t:obj:1"/><state state_ref="oval:t:ste:1"/>
    </dpkginfo_test>
  </tests>
  <objects>
    <dpkginfo_object xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                     id="oval:t:obj:1" version="1"><name var_ref="oval:t:var:1"/>
    </dpkginfo_object>
  </objects>
  <states>
    <dpkginfo_state xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"
                    id="oval:t:ste:1" version="1">
      <evr datatype="debian_evr_string" operation="less than">1.0</evr>
    </dpkginfo_state>
  </states>
  <variables>
    <constant_variable id="oval:t:var:1" datatype="string"><value>curl</value>
    </constant_variable>
  </variables>
</oval_definitions>
"""


def test_refresh_all_fresh_no_network(tmp_path):
    """refresh_all : caches fraîches → fresh (aucun fetch réseau)."""
    import xml.etree.ElementTree as ET
    import cve_data
    import ovaldata
    d = str(tmp_path)
    st_raw = {"curl": {"CVE-1": {"releases": {"bookworm": {
        "status": "resolved", "repositories": {"bookworm-security": "1.0"}}}}}}
    cve_data.refresh(d, fetch=lambda url: st_raw)
    ovaldata.refresh(d, "noble", fetch=lambda _c: ET.fromstring(_OVAL_MIN))
    ovaldata.refresh(d, "jammy", fetch=lambda _c: ET.fromstring(_OVAL_MIN))
    ovaldata.refresh(d, "focal", fetch=lambda _c: ET.fromstring(_OVAL_MIN))
    res = detect.refresh_all(d)
    assert res["debian-st"]["status"] == "fresh"
    for cn in ("focal", "jammy", "noble"):
        assert res[f"ubuntu-{cn}"]["status"] == "fresh"


def test_main_env_vigicortex_names(monkeypatch, tmp_path):
    """Cutover vigicortex : main lit les env VIGICORTEX_* fournies par les
    unites, PAS les anciens WATCHTOWER_* — 24/11 le service prod tournait
    sur lancien data-dir mort avec le mauvais moteur (echec permanent)."""
    calls = {}

    def fake_run(data_dir, vuls_url, timeout_s, engine='vuls'):
        calls['data_dir'] = data_dir
        calls['vuls_url'] = vuls_url
        calls['engine'] = engine
        return []

    monkeypatch.setattr(detect, 'run', fake_run)
    data = tmp_path / 'data'
    data.mkdir()
    monkeypatch.setenv('VIGICORTEX_DATA_DIR', str(data))
    monkeypatch.setenv('VIGICORTEX_VULS_URL', 'http://127.0.0.1:9')
    monkeypatch.setenv('VIGICORTEX_CVE_ENGINE', 'native')
    for old in ('WATCHTOWER_DATA_DIR', 'WATCHTOWER_VULS_URL',
                'WATCHTOWER_CVE_ENGINE'):
        monkeypatch.delenv(old, raising=False)
    rc = detect.main([])
    assert rc == 0
    assert calls['data_dir'] == str(data)
    assert calls['vuls_url'] == 'http://127.0.0.1:9'
    assert calls['engine'] == 'native'


def test_main_defaults_vigicortex_tree(monkeypatch):
    """Sans env, le data-dir par defaut est larbre vigicortex, pas
    lancien chemin /opt/watchtower."""
    calls = {}

    def fake_run(data_dir, vuls_url, timeout_s, engine='vuls'):
        calls['data_dir'] = data_dir
        return []

    monkeypatch.setattr(detect, 'run', fake_run)
    for v in ('VIGICORTEX_DATA_DIR', 'VIGICORTEX_VULS_URL',
              'VIGICORTEX_CVE_ENGINE', 'WATCHTOWER_DATA_DIR',
              'WATCHTOWER_VULS_URL', 'WATCHTOWER_CVE_ENGINE'):
        monkeypatch.delenv(v, raising=False)
    detect.main([])
    assert calls['data_dir'] == '/opt/vigicortex/hub/data'


if __name__ == "__main__":
    sys.exit(os.system(f"{sys.executable} -m pytest {os.path.abspath(__file__)} -v"))
