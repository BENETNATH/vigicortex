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
            {"name": "bash", "version": "5.2-2+deb12u1"},
            {"name": "coreutils", "version": "9.1-1"},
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
    assert set(scan["packages"]) == {"bash", "coreutils"}
    assert scan["packages"]["bash"]["release"] == ""  # debian : version incl. révision
    assert scan["scannedCves"] == {}


def test_build_scan_result_unsupported_os():
    assert detect.build_scan_result("h", _inventory(os_id="plan9")) is None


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


if __name__ == "__main__":
    sys.exit(os.system(f"{sys.executable} -m pytest {os.path.abspath(__file__)} -v"))
