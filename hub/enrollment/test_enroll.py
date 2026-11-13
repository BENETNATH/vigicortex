import json
import os
import tempfile

from fastapi.testclient import TestClient

from enroll import create_app


def make_client():
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    data_dir = tempfile.mkdtemp()
    app = create_app(db, data_dir)
    return TestClient(app), db, data_dir


def _approve(client, hostname):
    eid = client.post("/enroll", json={"hostname": hostname}).json()["id"]
    return client.post(f"/enroll/{eid}/approve").json()["token"]


def test_enroll_creates_pending():
    client, _, _ = make_client()
    r = client.post(
        "/enroll",
        json={
            "hostname": "lab-vm-01",
            "ip": "10.0.0.5",
            "os_info": {"name": "Debian GNU/Linux 12", "kernel": "6.1.0"},
            "services": ["nginx", "docker"],
            "containers": ["nextcloud", "seatable"],
            "logs": ["journal", "/var/log/nginx"],
            "propose": {"logs": ["journal"], "services": ["nginx"]},
        },
    )
    assert r.status_code == 202
    body = r.json()
    assert body["status"] == "pending"
    assert body["id"]
    p = client.get("/pending").json()["pending"]
    assert len(p) == 1
    assert p[0]["hostname"] == "lab-vm-01"
    assert p[0]["os_info"]["kernel"] == "6.1.0"


def test_approve_issues_token_and_registers():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "lab-vm-02"}).json()["id"]
    r = client.post(f"/enroll/{eid}/approve")
    assert r.status_code == 200
    assert r.json()["status"] == "approved"
    token = r.json()["token"]
    assert token
    inv = client.get("/inventory").json()["inventory"]
    assert len(inv) == 1
    assert inv[0]["hostname"] == "lab-vm-02"
    assert "token" not in inv[0]  # token not leaked in inventory


def test_report_requires_valid_token():
    client, _, _ = make_client()
    assert client.post("/report").status_code == 401
    assert client.post("/report", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_report_with_valid_token_accepted():
    client, _, _ = make_client()
    token = _approve(client, "lab-vm-03")
    r = client.post("/report", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["hostname"] == "lab-vm-03"


def test_report_stores_payload_for_digestion():
    client, _, data_dir = make_client()
    token = _approve(client, "lab-vm-06")
    vuls = {"host": "lab-vm-06", "vulns": [{"id": "CVE-2026-119618", "cvss": 9.8}]}
    r = client.post(
        "/report",
        json={"type": "vuls", "data": vuls},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200
    # timestamped copy + a stable "latest" pointer, both under the host dir
    host_dir = os.path.join(data_dir, "lab-vm-06")
    assert os.path.isdir(host_dir)
    latest = os.path.join(host_dir, "vuls.latest.json")
    assert os.path.isfile(latest)
    assert json.load(open(latest)) == vuls
    stamped = [f for f in os.listdir(host_dir) if f.startswith("vuls-") and f.endswith(".json")]
    assert len(stamped) == 1


def test_report_stores_raw_vuls_scan_normalized():
    client, _, data_dir = make_client()
    token = _approve(client, "lab-vm-08")
    raw_scan = {
        "jsonVersion": 4,
        "serverName": "lab-vm-08",
        "family": "ubuntu",
        "release": "24.04",
        "packages": {"nginx": {"name": "nginx", "version": "1.18.0-2"}},
        "scannedCves": {
            "CVE-2026-4242": {
                "cveContents": {"nvd": [{"cvss3Score": 9.1, "cvss3Severity": "Critical"}]},
                "affectedPackages": [{"name": "nginx", "notFixedYet": True, "fixState": "unfixed"}],
            }
        },
        "errors": [],
        "warnings": [],
    }
    r = client.post(
        "/report",
        json={"type": "vuls", "data": raw_scan},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200
    latest = json.load(open(os.path.join(data_dir, "lab-vm-08", "vuls.latest.json")))
    # schéma digest (plus le ScanResult brut)
    assert latest["host"] == "lab-vm-08"
    assert latest["vulns"] == [
        {
            "id": "CVE-2026-4242",
            "cvss": 9.1,
            "severity": "critical",
            "package": "nginx",
            "installed": "1.18.0-2",
            "fixed": None,
            "fixedState": "unfixed",
        }
    ]


def test_report_isolates_hosts():
    client, _, data_dir = make_client()
    t_a = _approve(client, "host-a")
    t_b = _approve(client, "host-b")
    client.post("/report", json={"type": "os", "data": {"host": "a"}},
                headers={"Authorization": f"Bearer {t_a}"})
    client.post("/report", json={"type": "os", "data": {"host": "b"}},
                headers={"Authorization": f"Bearer {t_b}"})
    assert json.load(open(os.path.join(data_dir, "host-a", "os.latest.json")))["host"] == "a"
    assert json.load(open(os.path.join(data_dir, "host-b", "os.latest.json")))["host"] == "b"


def test_reject():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "lab-vm-04"}).json()["id"]
    r = client.post(f"/enroll/{eid}/reject")
    assert r.json()["status"] == "rejected"
    assert client.get("/inventory").json()["inventory"] == []
    assert client.post("/report", headers={"Authorization": "Bearer x"}).status_code == 401


def test_approve_twice_conflicts():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "lab-vm-05"}).json()["id"]
    client.post(f"/enroll/{eid}/approve")
    r = client.post(f"/enroll/{eid}/approve")
    assert r.status_code == 409


def test_unknown_enrollment_404():
    client, _, _ = make_client()
    assert client.post("/enroll/deadbeef/approve").status_code == 404


def test_status_reveals_token_only_after_approval():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "lab-vm-07"}).json()["id"]
    s = client.get(f"/enroll/{eid}/status").json()
    assert s["status"] == "pending"
    assert "token" not in s
    client.post(f"/enroll/{eid}/approve")
    s = client.get(f"/enroll/{eid}/status").json()
    assert s["status"] == "approved"
    assert s["token"]


def test_revoke_approved_target_invalidates_token():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "lab-vm-07"}).json()["id"]
    r = client.post(f"/enroll/{eid}/approve")
    assert r.status_code == 200
    token = r.json()["token"]
    assert client.post("/report", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    rv = client.post(f"/enroll/{eid}/revoke")
    assert rv.status_code == 200
    assert rv.json()["status"] == "revoked"
    # le token révocué ne pousse plus rien
    assert client.post("/report", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    # plus dans l'inventaire
    inv = client.get("/inventory").json()["inventory"]
    assert all(h["hostname"] != "lab-vm-07" for h in inv)


def test_revoke_pending_conflicts():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "lab-vm-08"}).json()["id"]
    assert client.post(f"/enroll/{eid}/revoke").status_code == 409


def test_revoke_unknown_404():
    client, _, _ = make_client()
    assert client.post("/enroll/deadbeef00/revoke").status_code == 404
