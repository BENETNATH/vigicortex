"""Portal accounts: login sessions, roles, CSRF, last-admin protection, enrollment page, dist files."""

import hashlib
import time

import pytest
from fastapi.testclient import TestClient

from vigicortex import accounts, app_admin, app_ingest, config, security
from vigicortex import db as dbm
from vigicortex import findings as fnd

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
    (dist / "ca.pem").write_text(
        "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n"
    )
    monkeypatch.setenv("VC_DIST_DIR", str(dist))
    st = config.load()
    st.data_dir.mkdir(parents=True)
    dbm.init(st.db_path)
    return st


def login(c, user="admin", pw=PW, nxt="/"):
    return c.post(
        "/login",
        data={"username": user, "password": pw, "next": nxt},
        follow_redirects=False,
    )


def add_user(s, name, role, pw=PW):
    with dbm.session(s.db_path) as c:
        accounts.create_user(c, name, pw, role)


def finding(s, kind="log", key="log:x", sev="high"):
    with dbm.session(s.db_path) as c:
        return fnd.upsert(
            c, None, kind, key, sev, "t", {"untrusted_sample": "<b>x</b>"}
        )[0]


def test_v20_operator_becomes_admin_and_logs_in_with_a_session(s):
    c = TestClient(app_admin.create_app(s))
    r = login(c, nxt="/findings")
    assert r.status_code == 303 and r.headers["location"] == "/findings"
    ck = r.headers["set-cookie"]
    assert "HttpOnly" in ck and "SameSite=lax" in ck.replace("Lax", "lax")
    assert c.get("/api/v1/me").json() == {
        "name": "admin",
        "kind": "user",
        "role": "admin",
        "can": ["admin", "agent", "operate", "read"],
        "two_factor": "off",
        "two_factor_required": False,
    }
    assert "Accounts" in c.get("/").text
    with dbm.reader(s.db_path) as d:
        sid_hashes = [r[0] for r in d.execute("SELECT sid_hash FROM sessions")]
    assert (
        len(sid_hashes) == 1 and c.cookies.get("vc_session") not in sid_hashes
    )  # only the hash is stored


def test_login_failures_and_open_redirect(s):
    c = TestClient(app_admin.create_app(s))
    r = login(c, pw="wrong password here")
    assert (
        r.status_code == 200
        and "Wrong user name or password" in r.text
        and "set-cookie" not in r.headers
    )
    assert login(c, nxt="//evil.example/x").headers["location"] == "/"
    assert login(c, nxt="https://evil.example/").headers["location"] == "/"
    assert (
        c.post(
            "/login",
            data={"username": "admin", "password": PW},
            headers={"Origin": "https://evil.example"},
            follow_redirects=False,
        ).status_code
        == 403
    )  # no login CSRF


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
    assert (
        v.post(f"/api/v1/findings/{fid}/ack", json={}, headers=CSRF).status_code == 403
    )
    assert (
        v.get("/enroll").status_code == 403 and v.get("/admin/users").status_code == 403
    )
    o = TestClient(app_admin.create_app(s))
    login(o, "otto")
    assert o.post(f"/api/v1/findings/{fid}/ack", json={}, headers=CSRF).json() == {
        "ok": True
    }
    assert o.get("/enroll").status_code == 200
    assert (
        o.post(
            "/api/v1/enroll-codes", json={"label": "web-01"}, headers=CSRF
        ).status_code
        == 200
    )
    assert o.get("/admin/users").status_code == 403
    assert (
        o.post(
            "/api/v1/users",
            json={"username": "x", "password": PW, "role": "admin"},
            headers=CSRF,
        ).status_code
        == 403
    )
    assert o.delete("/api/v1/hosts/web-01", headers=CSRF).status_code == 403


def test_session_needs_csrf_header_for_changes(s):
    fid = finding(s)
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert c.post(f"/api/v1/findings/{fid}/ack", json={}).status_code == 403
    assert (
        c.post(
            f"/api/v1/findings/{fid}/ack",
            json={},
            headers={**CSRF, "Origin": "https://evil.example"},
        ).status_code
        == 403
    )
    assert c.post("/logout").status_code == 403
    assert c.post("/logout", headers=CSRF).status_code == 200
    assert c.get("/api/v1/me").status_code == 401  # session ended server-side


def test_role_change_disable_and_password_reset_apply_immediately(s):
    add_user(s, "otto", "operator")
    o = TestClient(app_admin.create_app(s))
    login(o, "otto")
    a = TestClient(app_admin.create_app(s))
    login(a)
    assert a.patch(
        "/api/v1/users/otto", json={"role": "viewer"}, headers=CSRF
    ).json() == {"ok": True}
    assert o.get("/api/v1/me").json()["role"] == "viewer"
    assert a.post(
        "/api/v1/users/otto/password",
        json={"password": "another long password"},
        headers=CSRF,
    ).json() == {"ok": True}
    assert o.get("/api/v1/me").status_code == 401  # logged out everywhere
    login(o, "otto", "another long password")
    assert a.patch(
        "/api/v1/users/otto", json={"disabled": True}, headers=CSRF
    ).json() == {"ok": True}
    assert o.get("/api/v1/me").status_code == 401
    assert "Wrong user name" in login(o, "otto", "another long password").text


def test_last_admin_cannot_be_removed(s):
    a = TestClient(app_admin.create_app(s))
    login(a)
    assert (
        "last active admin"
        in a.patch(
            "/api/v1/users/admin", json={"role": "operator"}, headers=CSRF
        ).json()["error"]
    )
    assert (
        "last active admin"
        in a.patch("/api/v1/users/admin", json={"disabled": True}, headers=CSRF).json()[
            "error"
        ]
    )
    assert (
        "own account" in a.delete("/api/v1/users/admin", headers=CSRF).json()["error"]
    )
    assert a.post(
        "/api/v1/users",
        json={"username": "boss", "password": PW, "role": "admin"},
        headers=CSRF,
    ).json() == {"ok": True}
    assert (
        a.post(
            "/api/v1/users",
            json={"username": "x", "password": "short", "role": "viewer"},
            headers=CSRF,
        ).status_code
        == 422
    )
    assert a.patch(
        "/api/v1/users/admin", json={"role": "operator"}, headers=CSRF
    ).json() == {"ok": True}
    assert a.get("/api/v1/users").status_code == 403  # demoted: applies at once


def test_change_own_password(s):
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert (
        c.post(
            "/api/v1/me/password",
            json={"current": "wrong wrong wrong", "password": "a brand new password"},
            headers=CSRF,
        ).status_code
        == 422
    )
    assert c.post(
        "/api/v1/me/password",
        json={"current": PW, "password": "a brand new password"},
        headers=CSRF,
    ).json()["ok"]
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
    r = c.get(
        "/api/v1/me",
        headers={"Authorization": "Basic " + base64.b64encode(b"admin:bad").decode()},
    )
    assert (
        r.status_code == 401 and "www-authenticate" not in r.headers
    )  # no browser pop-up


def test_resolve_only_for_findings_that_do_not_resolve_by_themselves(s):
    cve = finding(s, "cve", "cve:openssl")
    log = finding(s, "log", "log:x")
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert (
        c.post(f"/api/v1/findings/{cve}/resolve", json={}, headers=CSRF).status_code
        == 409
    )
    assert c.post(f"/api/v1/findings/{log}/resolve", json={}, headers=CSRF).json() == {
        "ok": True
    }
    r = c.post(
        "/api/v1/findings-bulk", json={"ids": [cve, log], "action": "ack"}, headers=CSRF
    ).json()
    assert r == {"done": [cve, log], "skipped": []}
    r = c.post(
        "/api/v1/findings-bulk",
        json={"ids": [cve, log], "action": "resolve"},
        headers=CSRF,
    ).json()
    assert r == {"done": [log], "skipped": [cve]}
    page = c.get("/findings?status=").text
    assert f'data-post="/api/v1/findings/{cve}/resolve"' not in page
    assert "&lt;b&gt;x&lt;/b&gt;" in c.get(f"/findings/{log}").text  # host text escaped


def test_enroll_page_gives_a_pinned_one_line_install(s):
    c = TestClient(app_admin.create_app(s))
    login(c)
    page = c.get("/enroll").text
    agent_sha = hashlib.sha256((s.dist_dir / "vc-agent").read_bytes()).hexdigest()
    ca_sha = hashlib.sha256((s.dist_dir / "ca.pem").read_bytes()).hexdigest()
    assert (
        agent_sha in page and ca_sha in page and 'U="https://192.0.2.10:8780"' in page
    )
    assert (
        'cafile="ca.pem"' in page
        and "curl" not in page.split("cmd-template")[1]
        and "@CODE@" in page
    )
    assert (
        "--code-file code" in page and "--code @CODE@" not in page
    )  # the code goes to a 0600 file, not argv
    assert "(umask 077; printf '%s\\n' '@CODE@' > code)" in page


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
        for path in (
            "/",
            "/findings",
            f"/findings/{fid}",
            "/cve",
            "/cve?q=openssl",
            "/digests",
            "/status",
            "/account",
            "/enroll",
            "/admin/users",
            "/admin/tokens",
            "/hosts/nope",
            "/help",
        ):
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
    assert cli.main(["user", "delete", "admin"]) == 2  # last admin (imported from v2.0)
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


# ------------------------------------------------------------------ two-factor
def test_totp_matches_rfc6238_vectors():
    # RFC 6238 appendix B, SHA-1 key "12345678901234567890" (8-digit values, last 6 digits)
    import base64

    secret = base64.b32encode(b"12345678901234567890").decode()
    assert accounts.totp(secret, 59 // 30) == "287082"
    assert accounts.totp(secret, 1111111109 // 30) == "081804"
    assert accounts.totp(secret, 1234567890 // 30) == "005924"


def _enable_totp(c_client, pw=PW):
    j = c_client.post("/api/v1/me/2fa/totp", json={"password": pw}, headers=CSRF).json()
    assert j["qr"].startswith("data:image/svg+xml") and j["uri"].startswith(
        "otpauth://totp/VigiCortex:"
    )
    code = accounts.totp(j["secret"], int(time.time() // 30))
    r = c_client.post(
        "/api/v1/me/2fa/confirm", json={"kind": "totp", "code": code}, headers=CSRF
    ).json()
    assert r["ok"] and len(r["recovery_codes"]) == 10
    return j["secret"], r["recovery_codes"]


def test_app_2fa_setup_and_login(s):
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert (
        c.post(
            "/api/v1/me/2fa/totp", json={"password": "wrong wrong wrong"}, headers=CSRF
        ).status_code
        == 422
    )
    secret, codes = _enable_totp(c)
    assert c.get("/api/v1/me").json()["two_factor"] == "totp"  # current session kept
    # new sign-in: password, then the app code
    n = TestClient(app_admin.create_app(s))
    r = login(n, nxt="/findings")
    assert r.headers["location"].startswith(
        "/login/2fa"
    ) and "vc_session" not in r.headers.get("set-cookie", "")
    assert n.get("/api/v1/me").status_code == 401  # not signed in yet
    assert "authenticator app" in n.get("/login/2fa").text
    bad = n.post(
        "/login/2fa",
        data={"code": "000000", "next": "/findings"},
        follow_redirects=False,
    )
    assert "Wrong code" in bad.text
    # replay protection: the code used to turn 2FA on cannot be used again in the same step
    step = int(time.time() // 30)
    good = accounts.totp(secret, step + 1)
    r = n.post(
        "/login/2fa", data={"code": good, "next": "/findings"}, follow_redirects=False
    )
    assert r.status_code == 303 and r.headers["location"] == "/findings"
    assert n.get("/api/v1/me").json()["name"] == "admin"
    r2 = TestClient(app_admin.create_app(s))
    login(r2)
    assert (
        "Wrong code" in r2.post("/login/2fa", data={"code": good}).text
    )  # same code twice: refused
    # recovery code works once
    assert (
        r2.post(
            "/login/2fa", data={"code": codes[0]}, follow_redirects=False
        ).status_code
        == 303
    )
    r3 = TestClient(app_admin.create_app(s))
    login(r3)
    assert "Wrong code" in r3.post("/login/2fa", data={"code": codes[0]}).text


def test_2fa_challenge_is_limited_and_basic_auth_refused(s):
    c = TestClient(app_admin.create_app(s))
    login(c)
    _enable_totp(c)
    n = TestClient(app_admin.create_app(s))
    login(n)
    for _ in range(4):
        n.post("/login/2fa", data={"code": "111111"})
    r = n.post("/login/2fa", data={"code": "222222"})
    assert "sign in again" in r.text.lower() or "too many" in r.text.lower()
    import base64

    b = {"Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()}
    assert (
        TestClient(app_admin.create_app(s)).get("/api/v1/me", headers=b).status_code
        == 401
    )
    assert (
        n.get("/login/2fa", follow_redirects=False).status_code == 303
    )  # no challenge without a password


def test_email_2fa(s, monkeypatch):
    from vigicortex import notify

    sent = []
    monkeypatch.setattr(notify, "email_ready", lambda st: True)
    monkeypatch.setattr(
        notify, "send_email_to", lambda st, to, subj, body: sent.append((to, body))
    )
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert (
        c.post(
            "/api/v1/me/2fa/email",
            json={"password": PW, "email": "not-an-address"},
            headers=CSRF,
        ).status_code
        == 422
    )
    r = c.post(
        "/api/v1/me/2fa/email",
        json={"password": PW, "email": "benoit@example.org"},
        headers=CSRF,
    ).json()
    assert r == {"sent_to": "b***@example.org"}
    code = (
        sent[-1][1].split()[sent[-1][1].split().index("in:") + 1]
        if "in:" in sent[-1][1]
        else next(w for w in sent[-1][1].split() if w.isdigit() and len(w) == 6)
    )
    assert sent[-1][0] == ["benoit@example.org"]
    assert (
        c.post(
            "/api/v1/me/2fa/confirm",
            json={"kind": "email", "code": "000000"},
            headers=CSRF,
        ).status_code
        == 422
    )
    assert c.post(
        "/api/v1/me/2fa/confirm", json={"kind": "email", "code": code}, headers=CSRF
    ).json()["ok"]
    n = TestClient(app_admin.create_app(s))
    login(n)
    login_code = next(w for w in sent[-1][1].split() if w.isdigit() and len(w) == 6)
    assert "b***@example.org" in n.get("/login/2fa").text
    assert (
        n.post(
            "/login/2fa", data={"code": login_code}, follow_redirects=False
        ).status_code
        == 303
    )


def test_repeated_signins_reuse_the_mfa_challenge_and_one_mail(s, monkeypatch):
    """Sign-ins with the right password must not flood the mailbox: the live
    challenge is reused and a new code goes out only after RESEND_AFTER."""
    from vigicortex import notify

    sent = []
    monkeypatch.setattr(notify, "email_ready", lambda st: True)
    monkeypatch.setattr(
        notify, "send_email_to", lambda st, to, subj, body: sent.append((to, body))
    )
    c = TestClient(app_admin.create_app(s))
    login(c)
    assert (
        c.post(
            "/api/v1/me/2fa/email",
            json={"password": PW, "email": "ops@example.org"},
            headers=CSRF,
        ).status_code
        == 200
    )
    code = next(w for w in sent[-1][1].split() if w.isdigit() and len(w) == 6)
    assert c.post(
        "/api/v1/me/2fa/confirm", json={"kind": "email", "code": code}, headers=CSRF
    ).json()["ok"]
    sent.clear()
    for _ in range(3):
        r = login(TestClient(app_admin.create_app(s)))
        assert r.status_code == 303 and r.headers["location"].startswith("/login/2fa")
        assert "vc_2fa=" in r.headers.get("set-cookie", "")
    assert len(sent) == 1  # 3 logins = 1 mail
    with dbm.reader(s.db_path) as d:
        assert (
            d.execute(
                "SELECT COUNT(*) FROM mfa_challenges WHERE purpose='login'"
            ).fetchone()[0]
            == 1
        )
    with dbm.session(s.db_path) as d:  # past RESEND_AFTER: a new code
        d.execute(
            f"UPDATE mfa_challenges SET sent_at=sent_at-{accounts.RESEND_AFTER + 5}"
        )
    login(TestClient(app_admin.create_app(s)))
    assert len(sent) == 2
    with dbm.reader(s.db_path) as d:
        assert (
            d.execute(
                "SELECT COUNT(*) FROM mfa_challenges WHERE purpose='login'"
            ).fetchone()[0]
            == 1
        )


def test_wrong_password_creates_no_mfa_challenge(s, monkeypatch):
    """The wrong-password path is unchanged: no challenge, no mail."""
    from vigicortex import notify

    sent = []
    monkeypatch.setattr(notify, "email_ready", lambda st: True)
    monkeypatch.setattr(
        notify, "send_email_to", lambda st, to, subj, body: sent.append((to, body))
    )
    c = TestClient(app_admin.create_app(s))
    login(c)
    c.post(
        "/api/v1/me/2fa/email",
        json={"password": PW, "email": "ops@example.org"},
        headers=CSRF,
    )
    code = next(w for w in sent[-1][1].split() if w.isdigit() and len(w) == 6)
    c.post("/api/v1/me/2fa/confirm", json={"kind": "email", "code": code}, headers=CSRF)
    sent.clear()
    r = login(TestClient(app_admin.create_app(s)), pw="wrong password here")
    assert r.status_code == 200 and "Wrong user name or password" in r.text
    assert sent == []
    with dbm.reader(s.db_path) as d:
        assert (
            d.execute(
                "SELECT COUNT(*) FROM mfa_challenges WHERE purpose='login'"
            ).fetchone()[0]
            == 0
        )


def test_wrong_passwords_cannot_lock_an_account(s):
    """Someone without the password must not be able to keep the owner out: wrong attempts
    interleaved with right ones (which reset the per-IP lockout) never block the right password."""
    c = TestClient(app_admin.create_app(s))
    for i in range(20):
        r = login(c, pw=PW if i % 5 == 4 else "wrong password here")
        assert r.status_code == (303 if i % 5 == 4 else 200), i
    assert login(c).status_code == 303


def test_signin_code_mails_are_capped_but_the_last_code_still_works(s, monkeypatch):
    """At most 10 sign-in code mails per account and hour; past that, a right password still
    reaches the second step and the last code sent still signs in."""
    from vigicortex import notify

    sent = []
    monkeypatch.setattr(notify, "email_ready", lambda st: True)
    monkeypatch.setattr(
        notify, "send_email_to", lambda st, to, subj, body: sent.append((to, body))
    )
    app = app_admin.create_app(s)
    c = TestClient(app)
    login(c)
    c.post(
        "/api/v1/me/2fa/email",
        json={"password": PW, "email": "ops@example.org"},
        headers=CSRF,
    )
    code = next(w for w in sent[-1][1].split() if w.isdigit() and len(w) == 6)
    assert c.post(
        "/api/v1/me/2fa/confirm", json={"kind": "email", "code": code}, headers=CSRF
    ).json()["ok"]
    sent.clear()
    for _ in range(12):
        with dbm.session(s.db_path) as d:  # every sign-in may mail again
            d.execute(
                f"UPDATE mfa_challenges SET sent_at=sent_at-{accounts.RESEND_AFTER + 5}"
            )
        n = TestClient(app)
        r = login(n)
        assert r.status_code == 303 and r.headers["location"].startswith("/login/2fa")
    assert len(sent) == 10
    with dbm.session(s.db_path) as d:
        d.execute(
            f"UPDATE mfa_challenges SET sent_at=sent_at-{accounts.RESEND_AFTER + 5}"
        )
    assert "A new code was sent" not in n.post("/login/2fa", data={"resend": "1"}).text
    assert len(sent) == 10  # the resend button is capped too
    last = next(w for w in sent[-1][1].split() if w.isdigit() and len(w) == 6)
    assert (
        n.post("/login/2fa", data={"code": last}, follow_redirects=False).status_code
        == 303
    )


def test_required_2fa_limits_new_accounts_to_set_up(s, monkeypatch):
    monkeypatch.setenv("VC_REQUIRE_2FA", "1")
    st = config.load()
    c = TestClient(app_admin.create_app(st))
    login(c)
    r = c.get("/", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/account?setup=2fa"
    assert c.get("/api/v1/hosts").status_code == 403
    assert "required on this hub" in c.get("/account").text
    _enable_totp(c)
    assert c.get("/").status_code == 200
    assert (
        c.post(
            "/api/v1/me/2fa/disable", json={"password": PW}, headers=CSRF
        ).status_code
        == 422
    )


def test_admin_resets_2fa(s):
    add_user(s, "otto", "operator")
    o = TestClient(app_admin.create_app(s))
    login(o, "otto")
    _enable_totp(o)
    a = TestClient(app_admin.create_app(s))
    login(a)
    assert "app" in a.get("/admin/users").text
    assert a.patch(
        "/api/v1/users/otto", json={"reset_2fa": True}, headers=CSRF
    ).json() == {"ok": True}
    assert o.get("/api/v1/me").status_code == 401  # signed out
    assert login(TestClient(app_admin.create_app(s)), "otto").headers["location"] == "/"


def test_cli_hosts_lists_enrolled_hosts(s, capsys):
    from vigicortex import cli

    with dbm.session(s.db_path) as c:
        c.execute(
            "INSERT INTO hosts(name, machine_hash, token_hash, created_at, status, last_ip, last_seen) "
            "VALUES('web-01','m1','h1',1,'active','192.0.2.7',2), ('old','m2','h2',1,'revoked','192.0.2.9',2)"
        )
    assert cli.main(["hosts", "--json"]) == 0
    import json

    assert json.loads(capsys.readouterr().out) == [
        {"name": "web-01", "ip": "192.0.2.7", "last_seen": 2}
    ]


def test_help_page_shows_this_hub_to_admins_only(s):
    add_user(s, "vera", "viewer")
    v = TestClient(app_admin.create_app(s))
    login(v, "vera")
    page = v.get("/help").text
    assert (
        "Where things are" in page
        and "vigicortex-update" in page
        and "This hub" not in page
    )
    a = TestClient(app_admin.create_app(s))
    login(a)
    page = a.get("/help").text
    assert (
        "This hub" in page
        and str(s.data_dir) in page
        and "https://192.0.2.10:8780" in page
    )
