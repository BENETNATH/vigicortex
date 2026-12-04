"""Portal accounts: login sessions, roles, CSRF, last-admin protection, enrollment page, dist files."""
import hashlib
import time

import pytest
from fastapi.testclient import TestClient

from vigicortex import accounts, app_admin, app_ingest, config, db as dbm, findings as fnd, security

PW = "correct horse battery staple"
CSRF = {"X-VC-CSRF": "1"}


@pytest.fixture()
def s(tmp_path, monkeypatch):
    monkeypatch.setenv("VC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VC_ALLOW_INSECURE_HTTP", "1")
    monkeypatch.setenv("VC_DISABLE_FEEDS", "1")
    monkeypatch.setenv("VC_OPERATOR_PASSWORD_HASH", security.hash_password(PW))
    monkeypatch.setenv("VC_INGEST_URL", "https://192.0.2.10:8780/")
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "vc-agent").write_text("#!/usr/bin/env python3\nprint('agent')\n")
    (dist / "ca.pem").write_text("-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n")
    monkeypatch.setenv("VC_DIST_DIR", str(dist))
    st = config.load()
    st.data_dir.mkdir(parents=True)
    dbm.init(st.db_path)
    return st


def login(c, user="admin", pw=PW, nxt="/"):
    return c.post("/login", data={"username": user, "password": pw, "next": nxt}, follow_redirects=False)


def add_user(s, name, role, pw=PW):
    with dbm.session(s.db_path) as c:
        accounts.create_user(c, name, pw, role)


def finding(s, kind="log", key="log:x", sev="high"):
    with dbm.session(s.db_path) as c:
        return fnd.upsert(c, None, kind, key, sev, "t", {"untrusted_sample": "<b>x</b>"})[0]


def test_v20_operator_becomes_admin_and_logs_in_with_a_session(s):
    c = TestClient(app_admin.create_app(s))
    r = login(c, nxt="/findings")
    assert r.status_code == 303 and r.headers["location"] == "/findings"
    ck = r.headers["set-cookie"]
    assert "HttpOnly" in ck and "SameSite=lax" in ck.replace("Lax", "lax")
    assert c.get("/api/v1/me").json() == {"name": "admin", "kind": "user", "role": "admin",
                                            "can": ["admin", "agent", "operate", "read"]}
    assert "Accounts" in c.get("/").text
    with dbm.reader(s.db_path) as d:
        sid_hashes = [r[0] for r in d.execute("SELECT sid_hash FROM sessions")]
    assert len(sid_hashes) == 1 and c.cookies.get("vc_session") not in sid_hashes   # only the hash is stored


def test_login_failures_and_open_redirect(s):
    c = TestClient(app_admin.create_app(s))
    r = login(c, pw="wrong password here")
    assert r.status_code == 200 and "Wrong user name or password" in r.text and "set-cookie" not in r.headers
    assert login(c, nxt="//evil.example/x").headers["location"] == "/"
    assert login(c, nxt="https://evil.example/").headers["location"] == "/"
    assert c.post("/login", data={"username": "admin", "password": PW}, headers={"Origin": "https://evil.example"},
                  follow_redirects=False).status_code == 403                 # no login CSRF


def test_lockout_after_repeated_failures(s):
    c = TestClient(app_admin.create_app(s))
    for _ in range(5):
        login(c, pw="nope nope nope nope")
    r = login(c)
    assert "Too many failed attempts" in r.text and "set-cookie" not in r.headers


def test_roles(s):
    add_user(s, "vera", "viewer")
    add_user(s, "otto", "operator")
    fid = finding(s)
    v = TestClient(app_admin.create_app(s))
    login(v, "vera")
    assert v.get("/").status_code == 200 and "Add a host" not in v.get("/").text
    assert v.post(f"/api/v1/findings/{fid}/ack", json={}, headers=CSRF).status_code == 403
    assert v.get("/enroll").status_code == 403 and v.get("/admin/users").status_code == 403
    o = TestClient(app_admin.create_app(s))
    login(o, "otto")
    assert o.post(f"/api/v1/findings/{fid}/ack", json={}, headers=CSRF).json() == {"ok": True}
    assert o.get("/enroll").status_code == 200
    assert o.post("/api/v1/enroll-codes", json={"label": "web-01"}, headers=CSRF).status_code == 200
    assert o.get("/admin/users").status_code == 403
    assert o.post("/api/v1/users", json={"username": "x", "password": PW, "role": "admin"},
                  headers=CSRF).status_code == 403
    assert o.delete("/api/v1/hosts/web-01", headers=CSRF).status_code == 403


def test_session_needs_csrf_header_for_changes(s):
    fid = finding(s)
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert c.post(f"/api/v1/findings/{fid}/ack", json={}).status_code == 403
    assert c.post(f"/api/v1/findings/{fid}/ack", json={},
                  headers={**CSRF, "Origin": "https://evil.example"}).status_code == 403
    assert c.post("/logout").status_code == 403
    assert c.post("/logout", headers=CSRF).status_code == 200
    assert c.get("/api/v1/me").status_code == 401                          # session ended server-side


def test_role_change_disable_and_password_reset_apply_immediately(s):
    add_user(s, "otto", "operator")
    o = TestClient(app_admin.create_app(s))
    login(o, "otto")
    a = TestClient(app_admin.create_app(s))
    login(a)
    assert a.patch("/api/v1/users/otto", json={"role": "viewer"}, headers=CSRF).json() == {"ok": True}
    assert o.get("/api/v1/me").json()["role"] == "viewer"
    assert a.post("/api/v1/users/otto/password", json={"password": "another long password"},
                  headers=CSRF).json() == {"ok": True}
    assert o.get("/api/v1/me").status_code == 401                         # logged out everywhere
    login(o, "otto", "another long password")
    assert a.patch("/api/v1/users/otto", json={"disabled": True}, headers=CSRF).json() == {"ok": True}
    assert o.get("/api/v1/me").status_code == 401
    assert "Wrong user name" in login(o, "otto", "another long password").text


def test_last_admin_cannot_be_removed(s):
    a = TestClient(app_admin.create_app(s))
    login(a)
    assert "last active admin" in a.patch("/api/v1/users/admin", json={"role": "operator"}, headers=CSRF).json()["error"]
    assert "last active admin" in a.patch("/api/v1/users/admin", json={"disabled": True}, headers=CSRF).json()["error"]
    assert "own account" in a.delete("/api/v1/users/admin", headers=CSRF).json()["error"]
    assert a.post("/api/v1/users", json={"username": "boss", "password": PW, "role": "admin"}, headers=CSRF).json() == {"ok": True}
    assert a.post("/api/v1/users", json={"username": "x", "password": "short", "role": "viewer"},
                  headers=CSRF).status_code == 422
    assert a.patch("/api/v1/users/admin", json={"role": "operator"}, headers=CSRF).json() == {"ok": True}
    assert a.get("/api/v1/users").status_code == 403                       # demoted: applies at once


def test_change_own_password(s):
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert c.post("/api/v1/me/password", json={"current": "wrong wrong wrong", "password": "a brand new password"},
                  headers=CSRF).status_code == 422
    assert c.post("/api/v1/me/password", json={"current": PW, "password": "a brand new password"},
                  headers=CSRF).json()["ok"]
    assert c.get("/api/v1/me").status_code == 401
    assert login(c, pw="a brand new password").status_code == 303


def test_idle_session_expires(s, monkeypatch):
    c = TestClient(app_admin.create_app(s))
    login(c)
    with dbm.session(s.db_path) as d:
        d.execute("UPDATE sessions SET last_seen=?", (time.time() - accounts.IDLE - 5,))
    assert c.get("/api/v1/me").status_code == 401
    assert c.get("/", follow_redirects=False).status_code == 303


def test_api_tokens_and_basic_still_work(s):
    c = TestClient(app_admin.create_app(s))
    import base64
    b = {"Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()}
    assert c.get("/api/v1/me", headers=b).json()["role"] == "admin"
    r = c.get("/api/v1/me", headers={"Authorization": "Basic " + base64.b64encode(b"admin:bad").decode()})
    assert r.status_code == 401 and "www-authenticate" not in r.headers     # no browser pop-up


def test_resolve_only_for_findings_that_do_not_resolve_by_themselves(s):
    cve = finding(s, "cve", "cve:openssl")
    log = finding(s, "log", "log:x")
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert c.post(f"/api/v1/findings/{cve}/resolve", json={}, headers=CSRF).status_code == 409
    assert c.post(f"/api/v1/findings/{log}/resolve", json={}, headers=CSRF).json() == {"ok": True}
    r = c.post("/api/v1/findings-bulk", json={"ids": [cve, log], "action": "ack"}, headers=CSRF).json()
    assert r == {"done": [cve, log], "skipped": []}
    r = c.post("/api/v1/findings-bulk", json={"ids": [cve, log], "action": "resolve"}, headers=CSRF).json()
    assert r == {"done": [log], "skipped": [cve]}
    page = c.get("/findings?status=").text
    assert f'data-post="/api/v1/findings/{cve}/resolve"' not in page
    assert "&lt;b&gt;x&lt;/b&gt;" in c.get(f"/findings/{log}").text                # host text escaped


def test_enroll_page_gives_a_pinned_one_line_install(s):
    c = TestClient(app_admin.create_app(s))
    login(c)
    page = c.get("/enroll").text
    agent_sha = hashlib.sha256((s.dist_dir / "vc-agent").read_bytes()).hexdigest()
    ca_sha = hashlib.sha256((s.dist_dir / "ca.pem").read_bytes()).hexdigest()
    assert agent_sha in page and ca_sha in page and "https://192.0.2.10:8780/dist/vc-agent" in page
    assert "--cacert ca.pem" in page and "@CODE@" in page


def test_ingest_serves_only_the_two_public_files(s, monkeypatch):
    ing = TestClient(app_ingest.create_app(s))
    assert ing.get("/dist/vc-agent").text.startswith("#!/usr/bin/env python3")
    assert "BEGIN CERTIFICATE" in ing.get("/dist/ca.pem").text
    assert ing.get("/dist/..%2Fhub.env").status_code == 404
    assert ing.get("/dist/token").status_code == 404
    monkeypatch.setenv("VC_INGEST_ALLOW_CIDRS", "10.0.0.0/8")
    ing = TestClient(app_ingest.create_app(config.load()))
    assert ing.get("/dist/vc-agent").status_code == 403


def test_every_page_renders_for_every_role(s):
    add_user(s, "vera", "viewer")
    add_user(s, "otto", "operator")
    fid = finding(s)
    for user in ("vera", "otto", "admin"):
        c = TestClient(app_admin.create_app(s))
        login(c, user)
        for path in ("/", "/findings", f"/findings/{fid}", "/cve", "/cve?q=openssl", "/digests", "/status",
                     "/account", "/enroll", "/admin/users", "/admin/tokens", "/hosts/nope"):
            r = c.get(path)
            assert r.status_code in (200, 403, 404), (user, path, r.status_code)
            assert "style=" not in r.text and "<script>" not in r.text, (user, path)


def test_cli_accounts(s, monkeypatch, capsys):
    from vigicortex import cli
    answers = iter(["a long enough password"] * 2 + ["another long password"] * 2)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(answers))
    assert cli.main(["user", "add", "otto", "--role", "operator"]) == 0
    assert cli.main(["user", "passwd", "otto"]) == 0
    assert cli.main(["user", "role", "otto"]) == 2
    assert cli.main(["user", "role", "otto", "--role", "viewer"]) == 0
    assert cli.main(["user", "delete", "admin"]) == 2                     # last admin (imported from v2.0)
    capsys.readouterr()
    assert cli.main(["user", "list"]) == 0
    out = capsys.readouterr().out
    assert "otto" in out and "viewer" in out and "admin" in out
    with dbm.reader(s.db_path) as c:
        assert accounts.authenticate(c, "otto", "another long password")


def test_set_password_recovers_access(s, monkeypatch):
    from vigicortex import cli
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "recovered password!")
    assert cli.main(["set-password", "--user", "rescue"]) == 0
    with dbm.reader(s.db_path) as c:
        u = accounts.authenticate(c, "rescue", "recovered password!")
        assert u and u["role"] == "admin"
