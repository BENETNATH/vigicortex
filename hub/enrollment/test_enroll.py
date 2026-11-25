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
    return client.post(f"/enroll/{eid}/approve", headers=ADMIN).json()["token"]


def test_enroll_creates_pending():
    client, _, _ = make_client()
    r = client.post(
        "/enroll",
        json={
            "hostname": "test-vm-01",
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
    p = client.get("/pending", headers=ADMIN).json()["pending"]
    assert len(p) == 1
    assert p[0]["hostname"] == "test-vm-01"
    assert p[0]["os_info"]["kernel"] == "6.1.0"


def test_approve_issues_token_and_registers():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "test-vm-02"}).json()["id"]
    r = client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    assert r.status_code == 200
    assert r.json()["status"] == "approved"
    token = r.json()["token"]
    assert token
    inv = client.get("/inventory", headers=ADMIN).json()["inventory"]
    assert len(inv) == 1
    assert inv[0]["hostname"] == "test-vm-02"
    assert "token" not in inv[0]  # token not leaked in inventory


def test_report_requires_valid_token():
    client, _, _ = make_client()
    assert client.post("/report").status_code == 401
    assert client.post("/report", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_report_with_valid_token_accepted():
    client, _, _ = make_client()
    token = _approve(client, "test-vm-03")
    r = client.post("/report", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert r.json()["hostname"] == "test-vm-03"


def test_report_stores_payload_for_digestion():
    client, _, data_dir = make_client()
    token = _approve(client, "test-vm-06")
    vuls = {"host": "test-vm-06", "vulns": [{"id": "CVE-2026-119618", "cvss": 9.8}]}
    r = client.post(
        "/report",
        json={"type": "vuls", "data": vuls},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200
    # timestamped copy + a stable "latest" pointer, both under the host dir
    host_dir = os.path.join(data_dir, "test-vm-06")
    assert os.path.isdir(host_dir)
    latest = os.path.join(host_dir, "vuls.latest.json")
    assert os.path.isfile(latest)
    assert json.load(open(latest)) == vuls
    stamped = [f for f in os.listdir(host_dir) if f.startswith("vuls-") and f.endswith(".json")]
    assert len(stamped) == 1


def test_report_stores_raw_vuls_scan_normalized():
    client, _, data_dir = make_client()
    token = _approve(client, "test-vm-08")
    raw_scan = {
        "jsonVersion": 4,
        "serverName": "test-vm-08",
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
    latest = json.load(open(os.path.join(data_dir, "test-vm-08", "vuls.latest.json")))
    # schéma digest (plus le ScanResult brut)
    assert latest["host"] == "test-vm-08"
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


# --- V0 (spec 2026-11-23 gateway-log-hardening) : IP réelle ------------------
# Le champ `ip` d'une enrollment doit être l'IP RÉELLE de connexion
# (request.client.host), pas le `ip` auto-déclaré par le client
# (spoofable — usage audit/trace seulement : l'allowlist gateway repose
# sur le hostname résolu, pas sur ce champ).


def test_enroll_stores_real_client_ip_not_declared_ip():
    """client.host = 10.1.2.3 (ASGI scope forcé), req.ip = '6.6.6.6'
    → la row stockée doit porter 10.1.2.3."""
    from enroll import create_app as _ca
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    data_dir = tempfile.mkdtemp()
    app = _ca(db, data_dir)

    async def wrapped(scope, receive, send):
        if scope["type"] == "http":
            scope["client"] = ("10.1.2.3", 443)
        await app(scope, receive, send)

    client = TestClient(wrapped)
    r = client.post("/enroll", json={"hostname": "v0-vm-01", "ip": "6.6.6.6"})
    assert r.status_code == 202
    p = client.get("/pending", headers=ADMIN).json()["pending"]
    assert len(p) == 1
    assert p[0]["hostname"] == "v0-vm-01"
    assert p[0]["ip"] == "10.1.2.3", \
        "V0 : ip stockée = l'IP réelle de connexion, pas req.ip (got %r)" % p[0]["ip"]


# --- audit CRITIQUE-2 : hostname — path traversal / collision de dossiers ----
# Le hostname devient un NOM DE DOSSIER sous data_dir (os.path.join) :
# « ../../opt/x », « alerts », « analysis », « _cve » devaient permettre
# d'écrire du JSON arbitraire ou d'écraser les dossiers internes du hub.

def test_enroll_rejects_path_traversal_hostname():
    client, _, _ = make_client()
    for bad in ("../../opt/x", "a/b", "..", "..%2f..", "a..b/../etc"):
        r = client.post("/enroll", json={"hostname": bad})
        assert r.status_code == 400, f"{bad!r} doit être refusé (got {r.status_code})"
        assert "hostname" in r.json()["detail"]
    # rien n'est enregistré
    assert client.get("/pending", headers=ADMIN).json()["pending"] == []


def test_enroll_rejects_colon_and_empty_hostname():
    client, _, _ = make_client()
    for bad in ("a:b", ":x", "", "a b", "über"):
        r = client.post("/enroll", json={"hostname": bad})
        assert r.status_code == 400, f"{bad!r} doit être refusé (got {r.status_code})"


def test_enroll_rejects_reserved_hostnames():
    client, _, data_dir = make_client()
    for bad in ("alerts", "analysis", "_cve", "_x", "ALERTS"):
        r = client.post("/enroll", json={"hostname": bad})
        assert r.status_code == 400, f"{bad!r} est un nom réservé (got {r.status_code})"
        assert "réservé" in r.json()["detail"] or "reserved" in r.json()["detail"]
    # les dossiers internes du data-dir ne sont PAS créés
    for name in ("alerts", "analysis", "_cve", "_x", "ALERTS"):
        assert not os.path.exists(os.path.join(data_dir, name))


def test_enroll_accepts_legit_hostname_formats():
    client, _, _ = make_client()
    for good in ("test-vm-01", "e2e-vm-01", "vm01", "a.b-c.d", "A1"):
        r = client.post("/enroll", json={"hostname": good})
        assert r.status_code == 202, f"{good!r} est légitime (got {r.status_code})"


def test_report_revalidates_hostname_from_db():
    """Filet : une row approuvée portant un hostname malveillant (DB migrée
    ou écrite à la main, contournement de /enroll) ne doit PAS écrire hors
    de data_dir/<hostname> : /report re-valide et refuse (400)."""
    client, db, data_dir = make_client()
    import sqlite3
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT INTO enrollments (id, hostname, status, token, created_at)"
        " VALUES ('trav000001', '../../opt/x', 'approved', 'tok-trav', '2026-11-23T00:00:00')"
    )
    conn.execute(
        "INSERT INTO enrollments (id, hostname, status, token, created_at)"
        " VALUES ('trav000002', 'alerts', 'approved', 'tok-alerts', '2026-11-23T00:00:00')"
    )
    conn.commit()
    conn.close()
    for tok in ("tok-trav", "tok-alerts"):
        r = client.post("/report", json={"type": "state", "data": {"x": 1}},
                        headers={"Authorization": f"Bearer {tok}"})
        assert r.status_code == 400, f"row hostname malveillant : 400 attendu (got {r.status_code})"
    assert not os.path.exists(os.path.join(data_dir, "..", "opt"))
    assert not os.path.isfile(os.path.join(data_dir, "alerts", "state.latest.json"))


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
    eid = client.post("/enroll", json={"hostname": "test-vm-04"}).json()["id"]
    r = client.post(f"/enroll/{eid}/reject", headers=ADMIN)
    assert r.json()["status"] == "rejected"
    assert client.get("/inventory", headers=ADMIN).json()["inventory"] == []
    assert client.post("/report", headers={"Authorization": "Bearer x"}).status_code == 401


def test_approve_twice_conflicts():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "test-vm-05"}).json()["id"]
    client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    r = client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    assert r.status_code == 409


def test_unknown_enrollment_404():
    client, _, _ = make_client()
    assert client.post("/enroll/deadbeef/approve", headers=ADMIN).status_code == 404


def test_status_reveals_token_only_after_approval():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "test-vm-07"}).json()["id"]
    s = client.get(f"/enroll/{eid}/status", headers=ADMIN).json()
    assert s["status"] == "pending"
    assert "token" not in s
    client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    s = client.get(f"/enroll/{eid}/status", headers=ADMIN).json()
    assert s["status"] == "approved"
    assert s["token"]


def test_revoke_approved_target_invalidates_token():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "test-vm-07"}).json()["id"]
    r = client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    assert r.status_code == 200
    token = r.json()["token"]
    assert client.post("/report", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    rv = client.post(f"/enroll/{eid}/revoke", headers=ADMIN)
    assert rv.status_code == 200
    assert rv.json()["status"] == "revoked"
    # le token révocué ne pousse plus rien
    assert client.post("/report", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    # plus dans l'inventaire
    inv = client.get("/inventory", headers=ADMIN).json()["inventory"]
    assert all(h["hostname"] != "test-vm-07" for h in inv)


def test_revoke_pending_conflicts():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "test-vm-08"}).json()["id"]
    assert client.post(f"/enroll/{eid}/revoke", headers=ADMIN).status_code == 409


def test_revoke_unknown_404():
    client, _, _ = make_client()
    assert client.post("/enroll/deadbeef00/revoke", headers=ADMIN).status_code == 404


# --- bug 14/11 : double enrollment d'un hostname approuvé  --------------------

def test_reenroll_approved_hostname_conflicts():
    """Un hostname déjà approuvé ne peut PAS créer une seconde row : son
    approbation émettrait un second token vivant, et sa révocation casserait
    le client (bug 14/11 — le client poussait 401 avec un token révoqué)."""
    client, _, _ = make_client()
    _approve(client, "test-vm-10")
    r = client.post("/enroll", json={"hostname": "test-vm-10"})
    assert r.status_code == 409
    assert "already enrolled" in r.json()["detail"]
    # la row approuvée est intacte et son token pousse toujours
    inv = client.get("/inventory", headers=ADMIN).json()["inventory"]
    assert len([h for h in inv if h["hostname"] == "test-vm-10"]) == 1


def test_reenroll_revoked_hostname_allowed():
    """Rotation volontaire : une fois l'ancienne row révoquée, le hostname
    peut se ré-enroller (le client récupère un nouveau token)."""
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "test-vm-11"}).json()["id"]
    client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    client.post(f"/enroll/{eid}/revoke", headers=ADMIN)
    r = client.post("/enroll", json={"hostname": "test-vm-11"})
    assert r.status_code == 202
    r2 = client.post(f"/enroll/{r.json()['id']}/approve", headers=ADMIN)
    assert r2.status_code == 200
    # le nouveau token pousse
    assert client.post(
        "/report", headers={"Authorization": f"Bearer {r2.json()['token']}"},
        json={"type": "state", "data": {"services": []}},
    ).status_code == 200


def test_approve_second_row_same_hostname_conflicts():
    """Filet : si une row pending existe déjà pour un hostname approuvé
    (créée avant le garde), son approbation est refusée."""
    client, db, _ = make_client()
    _approve(client, "test-vm-12")
    # création directe de la row pending (contournement du garde /enroll)
    import sqlite3
    conn = sqlite3.connect(db)
    conn.execute(
        "INSERT INTO enrollments (id, hostname, status, created_at)"
        " VALUES ('duprow000', 'test-vm-12', 'pending', '2026-11-14T21:56:33')"
    )
    conn.commit(); conn.close()
    r = client.post("/enroll/duprow000/approve", headers=ADMIN)
    assert r.status_code == 409
    assert "revoke it first" in r.json()["detail"]


def test_audit_traces_lifecycle():
    """Chaque action de cycle de vie laisse une trace dans la table audit
    (le probe silencieux du 14/11 aurait été attribuable en une requête)."""
    client, db, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "test-vm-13"}).json()["id"]
    client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    client.post(f"/enroll/{eid}/revoke", headers=ADMIN)
    import sqlite3
    conn = sqlite3.connect(db)
    actions = [r[0] for r in conn.execute(
        "SELECT action FROM audit WHERE hostname='test-vm-13' ORDER BY ts")]
    conn.close()
    assert actions == ["enroll", "approve", "revoke"]


# --- audit CRITIQUE-1 : routes admin protégées (secret header + loopback) ----
# Les routes d'administration (pending/inventory/approve/reject/revoke/
# status) étaient ouvertes sur 0.0.0.0:8790 : auto-approbation + exfiltration
# de bearer depuis le réseau. Contrat : header X-VigiCortex-Admin (secret 600
# côté hub) ET origine loopback ; secret absent → 403 mais service debout ;
# /health ouvert pour le preflight du bootstrap ; /poll côté cible (id =
# capacité 128 bits) pour la livraison du token.

ADMIN_HEADER = "X-VigiCortex-Admin"
ADMIN_SECRET = os.environ.get("VIGICORTEX_ADMIN_SECRET", "test-admin-secret")
ADMIN = {ADMIN_HEADER: ADMIN_SECRET}
ADMIN_ADMIN_ROUTES = [
    ("get", "/pending"),
    ("get", "/inventory"),
    ("post", "/enroll/deadbeef/approve"),
    ("post", "/enroll/deadbeef/reject"),
    ("post", "/enroll/deadbeef/revoke"),
    ("get", "/enroll/deadbeef/status"),
]


def test_admin_routes_403_without_header():
    client, _, _ = make_client()
    for method, route in ADMIN_ADMIN_ROUTES:
        r = getattr(client, method)(route)
        assert r.status_code == 403, f"{route} sans header : 403 attendu (got {r.status_code})"


def test_admin_routes_403_with_wrong_header():
    client, _, _ = make_client()
    for method, route in ADMIN_ADMIN_ROUTES:
        r = getattr(client, method)(route, headers={ADMIN_HEADER: "leak-ou-fabrique"})
        assert r.status_code == 403, f"{route} header erroné : 403 attendu (got {r.status_code})"


def test_admin_routes_work_with_header():
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "admin-vm-01"}).json()["id"]
    assert client.get("/pending", headers=ADMIN).status_code == 200
    assert client.get("/enroll/deadbeef/status", headers=ADMIN).status_code == 404
    r = client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    assert r.status_code == 200 and r.json()["token"]
    assert client.get("/inventory", headers=ADMIN).status_code == 200
    assert client.post(f"/enroll/{eid}/revoke", headers=ADMIN).status_code == 200
    assert client.post("/enroll/deadbeef/reject", headers=ADMIN).status_code == 404


def test_admin_secret_absent_403_and_service_up(monkeypatch):
    """AUCUNE valeur par défaut : secret absent → routes admin 403, mais le
    service démarre et le reste (health, enroll, report) fonctionne."""
    import enroll as _e
    monkeypatch.delenv("VIGICORTEX_ADMIN_SECRET", raising=False)
    client, _, _ = make_client()
    for method, route in ADMIN_ADMIN_ROUTES:
        r = getattr(client, method)(route, headers=ADMIN)
        assert r.status_code == 403, f"secret absent : {route} → 403 (got {r.status_code})"
    assert client.get("/health").status_code == 200
    assert client.post("/enroll", json={"hostname": "no-secret-vm"}).status_code == 202
    assert client.post("/report").status_code == 401


def test_admin_loopback_layer(monkeypatch):
    """Couche 2 : même header correct, une origine non-loopback est refusée
    (le secret peut fuiter — l'approval ne doit rester possible que SUR le
    hub). LoopbackOnly est désactivable (tests unitaires) via env."""
    import enroll as _e
    from types import SimpleNamespace

    def req(host):
        return SimpleNamespace(client=SimpleNamespace(host=host))

    monkeypatch.setenv("VIGICORTEX_ADMIN_LOOPBACK_ONLY", "1")
    assert _e._admin_allowed(req("127.0.0.1"), ADMIN_SECRET) is True
    assert _e._admin_allowed(req("::1"), ADMIN_SECRET) is True
    assert _e._admin_allowed(req("10.0.0.9"), ADMIN_SECRET) is False
    assert _e._admin_allowed(req("127.0.0.1"), "autre") is False
    assert _e._admin_allowed(req("127.0.0.1"), "") is False
    monkeypatch.setenv("VIGICORTEX_ADMIN_LOOPBACK_ONLY", "0")
    assert _e._admin_allowed(req("10.0.0.9"), ADMIN_SECRET) is True
    # secret absent : toujours False, même avec loopback désactivé
    monkeypatch.delenv("VIGICORTEX_ADMIN_SECRET", raising=False)
    assert _e._admin_allowed(req("127.0.0.1"), ADMIN_SECRET) is False


def test_health_open_preflight():
    client, _, _ = make_client()
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["ok"] is True


def test_poll_target_facing_token_delivery():
    """/poll (cible) : même forme que /status mais sans header admin — la
    capacité est l'id d'enrollment (128 bits, non énumérables). Sans /poll,
    le client ne pourrait JAMAIS récupérer son token (modèle push)."""
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "poll-vm-01"}).json()["id"]
    s = client.get(f"/enroll/{eid}/poll").json()
    assert s["status"] == "pending"
    assert "token" not in s
    token = client.post(f"/enroll/{eid}/approve", headers=ADMIN).json()["token"]
    s = client.get(f"/enroll/{eid}/poll").json()
    assert s["status"] == "approved"
    assert s["token"] == token
    assert client.get("/enroll/00000000000000000000000000000000/poll").status_code == 404


def test_poll_rate_limited(monkeypatch):
    import enroll as _e
    _e._rate_buckets.clear()
    monkeypatch.setenv("VIGICORTEX_RATE_POLL_MAX", "3")
    client, _, _ = make_client()
    codes = [client.get("/enroll/deadbeef/poll").status_code for _ in range(6)]
    assert codes[:3] == [404, 404, 404]
    assert 429 in codes[3:]


# --- D24 : anti-abus (rate limit) + historique change-only -------------------

def test_enroll_rate_limited(monkeypatch):
    """Au-delà de la borne par IP, /enroll répond 429 (anti brute-force)."""
    import enroll as _e
    _e._rate_buckets.clear()  # état global partagé entre tests
    monkeypatch.setenv("VIGICORTEX_RATE_ENROLL_MAX", "3")
    client, _, _ = make_client()
    codes = [client.post("/enroll", json={"hostname": f"test-vm-2{i}"}).status_code
             for i in range(5)]
    assert codes[:3] == [202, 202, 202]
    assert codes[3] == 429 and codes[4] == 429


def test_report_authfail_rate_limited(monkeypatch):
    """Les 401 en rafale depuis une même IP finissent en 429."""
    import enroll as _e
    _e._rate_buckets.clear()
    monkeypatch.setenv("VIGICORTEX_RATE_AUTHFAIL_MAX", "3")
    client, _, _ = make_client()
    codes = [client.post("/report", headers={"Authorization": "Bearer bad"},
                         ).status_code for _ in range(6)]
    assert codes[:3] == [401, 401, 401]
    assert 429 in codes[3:]


def test_report_writes_are_atomic(tmp_path, monkeypatch):
    """MOYEN-12 : le handler /report écrit l'historique horodaté ET
    latest.json via le helper atomique partagé (tmp + os.replace) — jamais
    de fichier partiel visible par le digest/la rétention (concurrents)."""
    import enroll as _e
    calls = []
    real = _e.atomic_write_json
    monkeypatch.setattr(_e, "atomic_write_json",
                        lambda path, obj: (calls.append(path), real(path, obj))[1])
    client, _, data_dir = make_client()
    token = _approve(client, "test-vm-22")
    r = client.post(
        "/report",
        json={"type": "state", "data": {"host": "test-vm-22", "services": []}},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert r.status_code == 200
    host_dir = os.path.join(data_dir, "test-vm-22")
    assert any(p.endswith("state.latest.json") for p in calls)
    assert any(os.path.basename(p).startswith("state-") and p.endswith(".json")
               for p in calls)
    # et les fichiers écrits sont JSON valides complets
    for p in calls:
        assert json.load(open(p))


# --- V2 (spec 2026-11-23 gateway-log-hardening) : identité log par cible ----
# Chaque cible approuvée a une identité basic-auth UNIQUE : user vc-<hostname>
# + pass aléatoire fort, générée à l'approbation, livrée via /poll, stockée
# agent.conf (600) côté cible. Le htpasswd gateway = une entrée $6$ (salt en
# DB) par cible approuvée. Révocation → identité détruite.


def test_approve_generates_log_identity_delivered_via_poll():
    import sqlite3
    import subprocess

    import gateway_reconcile as gr

    client, db, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "v2-vm-01"}).json()["id"]
    assert client.get(f"/enroll/{eid}/poll").json() == \
        {"id": eid, "status": "pending"}  # aucune identité avant approbation
    r = client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    assert r.status_code == 200
    p = client.get(f"/enroll/{eid}/poll").json()
    assert p["status"] == "approved"
    assert p["token"] == r.json()["token"]
    # identité par cible (V2)
    assert p["log_user"] == "vc-v2-vm-01"
    assert len(p["log_pass"]) >= 16
    # admin /status : même identité (l'opérateur vérifie la livraison)
    s = client.get(f"/enroll/{eid}/status", headers=ADMIN).json()
    assert s["log_user"] == "vc-v2-vm-01" and s["log_pass"] == p["log_pass"]
    # DB : user + pass + sel (le sel → htpasswd déterministe, V4)
    conn = sqlite3.connect(db)
    row = conn.execute(
        "SELECT log_user, log_pass, log_salt FROM enrollments WHERE id=?", (eid,)
    ).fetchone()
    conn.close()
    assert row[0] == "vc-v2-vm-01" and row[1] == p["log_pass"]
    assert row[2] is not None and len(row[2]) == 16
    # htpasswd généré depuis la DB : $6$ correct (oracle indépendant openssl)
    htp = gr.build_htpasswd([(row[0], row[2], row[1])]).strip()
    exp = subprocess.run(
        ["openssl", "passwd", "-6", "-salt", row[2], "--", row[1]],
        capture_output=True, text=True, check=True).stdout.strip()
    assert htp == "vc-v2-vm-01:" + exp


def test_revoke_destroys_log_identity():
    client, db, _ = make_client()
    import sqlite3
    eid = client.post("/enroll", json={"hostname": "v2-vm-02"}).json()["id"]
    client.post(f"/enroll/{eid}/approve", headers=ADMIN)
    assert client.get(f"/enroll/{eid}/poll").json()["log_user"] == "vc-v2-vm-02"
    assert client.post(f"/enroll/{eid}/revoke", headers=ADMIN).status_code == 200
    p = client.get(f"/enroll/{eid}/poll").json()
    assert p["status"] == "revoked"
    assert "token" not in p and "log_pass" not in p
    conn = sqlite3.connect(db)
    row = conn.execute(
        "SELECT token, log_user, log_pass, log_salt FROM enrollments WHERE id=?",
        (eid,)).fetchone()
    conn.close()
    assert row == (None, None, None, None)  # token ET identité détruits


def test_inventory_hides_log_pass():
    client, _, _ = make_client()
    _approve(client, "v2-vm-03")
    inv = client.get("/inventory", headers=ADMIN).json()["inventory"]
    assert len(inv) == 1
    assert "token" not in inv[0]
    assert "log_pass" not in inv[0]      # jamais le pass log en clair
    assert inv[0]["log_user"] == "vc-v2-vm-03"


# --- V1 (spec 2026-11-23) : trigger du reconcile gateway --------------------
# L'app (non-root) écrit un trigger à l'approve/revoke : le path unit root
# (vigicortex-gateway-reconcile.path) le regarde et déclenche le oneshot
# reconcile + reload nginx. Chemin via env VIGICORTEX_RECONCILE_TRIGGER
# (absent = pas de trigger, le timer périodique est le filet).


def test_approve_and_revoke_write_reconcile_trigger(tmp_path, monkeypatch):
    trig = tmp_path / ".reconcile-trigger"
    monkeypatch.setenv("VIGICORTEX_RECONCILE_TRIGGER", str(trig))
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "v1-vm-01"}).json()["id"]
    assert client.post(f"/enroll/{eid}/approve", headers=ADMIN).status_code == 200
    assert trig.is_file(), "approve : trigger reconcile écrit (path unit root)"
    assert "approve" in trig.read_text()
    content_after_approve = trig.read_text()
    assert client.post(f"/enroll/{eid}/revoke", headers=ADMIN).status_code == 200
    assert trig.read_text() != content_after_approve
    assert "revoke" in trig.read_text()


def test_trigger_write_failure_never_breaks_approve(tmp_path, monkeypatch):
    # best-effort : un chemin non écrivable ne fait JAMAIS échouer
    # l'approve (le timer périodique est le filet).
    monkeypatch.setenv("VIGICORTEX_RECONCILE_TRIGGER", "/proc/non-écritable-x")
    client, _, _ = make_client()
    eid = client.post("/enroll", json={"hostname": "v1-vm-02"}).json()["id"]
    assert client.post(f"/enroll/{eid}/approve", headers=ADMIN).status_code == 200


# --- V3 (D-S4, spec 2026-11-23) : gate IP courante sur les routes à token ---
# Les routes à token cible (/report, /client/*) n'acceptent que l'IP COURANTE
# de la cible (résolution du hostname + last-known-good de l'état reconcile).
# VIGICORTEX_TARGET_IP_GATING=1 par défaut (prod) ; conftest.py le met à 0
# pour la suite unitaire (TestClient, pas de DNS).


def test_report_ip_gate_rejects_stale_ip(monkeypatch):
    import gateway_reconcile as gr
    monkeypatch.setenv("VIGICORTEX_TARGET_IP_GATING", "1")
    monkeypatch.setattr(gr, "resolve_hostname",
                        lambda h: (_ for _ in ()).throw(OSError("dns down")))
    client, _, _ = make_client()
    token = _approve(client, "v3-vm-01")
    # IP inconnue du hub ni dans le LKG → fail-closed 403
    r = client.post("/report", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_report_ip_gate_with_forced_client_ip(monkeypatch):
    import gateway_reconcile as gr
    from enroll import create_app as _ca
    monkeypatch.setenv("VIGICORTEX_TARGET_IP_GATING", "1")
    monkeypatch.setattr(gr, "resolve_hostname",
                        lambda h: "10.0.0.9" if h == "v3-vm-03" else
                        (_ for _ in ()).throw(OSError("dns down")))
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    data_dir = tempfile.mkdtemp()
    app = _ca(db, data_dir)

    async def wrapped(scope, receive, send):
        if scope["type"] == "http":
            scope["client"] = ("10.0.0.9", 51234)
        await app(scope, receive, send)

    client = TestClient(wrapped)
    eid = client.post("/enroll", json={"hostname": "v3-vm-03"}).json()["id"]
    token = client.post(f"/enroll/{eid}/approve", headers=ADMIN).json()["token"]
    # IP courante de la cible → accepté
    r = client.post("/report", json={"type": "state", "data": {"x": 1}},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    # LKG : COUPURE DNS → repli sur l'état reconcile (pas de drop transitoire)
    lkg_path = tempfile.mktemp()
    with open(lkg_path, "w") as f:
        f.write('{"v3-vm-03": "10.0.0.9"}')
    monkeypatch.setenv("VIGICORTEX_GATEWAY_STATE", lkg_path)
    monkeypatch.setattr(gr, "resolve_hostname",
                        lambda h: (_ for _ in ()).throw(OSError("dns down")))
    r = client.post("/report", json={"type": "state", "data": {"x": 2}},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200, "LKG doit couvrir la coupure transitoire"
    # DNS coupé + pas d'état → fail-closed
    monkeypatch.delenv("VIGICORTEX_GATEWAY_STATE")
    r = client.post("/report", json={"type": "state", "data": {"x": 3}},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403
    # autre IP → 403
    async def wrapped_bad(scope, receive, send):
        if scope["type"] == "http":
            scope["client"] = ("10.6.6.6", 51234)
        await app(scope, receive, send)

    client_bad = TestClient(wrapped_bad)
    r = client_bad.post("/report", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_client_routes_ip_gate(monkeypatch):
    # /client/manifest + /client/file : même gate que /report
    import gateway_reconcile as gr
    monkeypatch.setenv("VIGICORTEX_TARGET_IP_GATING", "1")
    monkeypatch.setattr(gr, "resolve_hostname",
                        lambda h: (_ for _ in ()).throw(OSError("dns down")))
    client, _, _ = make_client()
    token = _approve(client, "v3-vm-04")
    r = client.get("/client/manifest",
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403
    r = client.get("/client/file", params={"path": "x"},
                   headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_ip_gate_disabled_by_env():
    # conftest.py met VIGICORTEX_TARGET_IP_GATING=0 : les tests existants
    # tournent sans DNS. Sans gate, tout push valide passe.
    import os as _os
    assert _os.environ.get("VIGICORTEX_TARGET_IP_GATING", "1") == "0"
    client, _, _ = make_client()
    token = _approve(client, "v3-vm-05")
    assert client.post("/report", headers={"Authorization": f"Bearer {token}"}
                       ).status_code == 200


def test_report_history_is_change_only():
    """Un push identique au précédent n'écrit PAS de nouvel historique
    horodaté (state/disk à chaque run → ~100 fichiers/jour/cible → ~0).
    Le témoin est la réponse du hub (path), pas le glob : l'horodatage a
    une granularité d'une seconde et deux pushes dans la même seconde
    écriraient le même nom de fichier."""
    client, _, _ = make_client()
    token = _approve(client, "test-vm-20")
    hdrs = {"Authorization": f"Bearer {token}"}
    body = {"type": "state", "data": {"host": "test-vm-20",
                                      "services": [{"name": "ssh", "status": "up"}]}}
    r1 = client.post("/report", json=body, headers=hdrs).json()
    assert r1["path"] is not None        # premier push : historique écrit
    r2 = client.post("/report", json=body, headers=hdrs).json()
    assert r2["path"] is None           # identique : PAS de nouvel historique
    body["data"]["services"][0]["status"] = "down"
    r3 = client.post("/report", json=body, headers=hdrs).json()
    assert r3["path"] is not None       # changement : historique écrit
