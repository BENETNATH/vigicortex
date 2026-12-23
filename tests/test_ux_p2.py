"""Lot P2 2026-12-08 (specs/2026-12-08-ux-ui-lot-p2.md): real-404 error pages inside the product
template, per-page titles, --faint contrast AA, no auto-submit on filter selects, toast live
region, % beside the fleet bars, neutral KPI cards at 0, login username refill, plain enroll
notice. Every assertion maps to a numbered point of the spec."""

import base64
import json
import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from vigicortex import accounts, app_admin, config, security
from vigicortex import db as dbm

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "vigicortex" / "web" / "static"
PW = "correct horse battery staple"
HTML = {"Accept": "text/html"}


@pytest.fixture()
def hub(tmp_path, monkeypatch):
    monkeypatch.setenv("VC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VC_ALLOW_INSECURE_HTTP", "1")
    monkeypatch.setenv("VC_DISABLE_FEEDS", "1")
    monkeypatch.setenv("VC_OPERATOR_PASSWORD_HASH", security.hash_password(PW))
    monkeypatch.setenv(
        "VC_INGEST_URL", "https://192.0.2.10:8780"
    )  # enroll page: agent branch
    s = config.load()
    s.data_dir.mkdir(parents=True)
    dbm.init(s.db_path)
    return s


def basic():
    return {
        "Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()
    }


def enroll_report(s, name):
    machine = "a" * 64
    from vigicortex import app_ingest

    ing = TestClient(app_ingest.create_app(s))
    code = security.new_enroll_code()
    with dbm.session(s.db_path) as c:
        c.execute(
            "INSERT INTO enroll_codes(code_hash, label, created_at, expires_at) VALUES(?,?,?,?)",
            (
                security.hash_secret(security.normalize_code(code)),
                name,
                time.time(),
                time.time() + 600,
            ),
        )
    tok = ing.post(
        "/api/v1/enroll", json={"code": code, "hostname": name, "machine": machine}
    ).json()["token"]
    rep = {
        "hostname": name,
        "machine": machine,
        "os": {
            "id": "debian",
            "version": "12",
            "codename": "bookworm",
            "kernel": "6.1.0",
        },
        "inventory_hash": "ab" * 32,
        "packages": [],
    }
    assert (
        ing.post(
            "/api/v1/report", json=rep, headers={"Authorization": "Bearer " + tok}
        ).status_code
        == 200
    )


def add_finding(s, host, severity, status="open", title="f"):
    with dbm.session(s.db_path) as c:
        hid = c.execute("SELECT id FROM hosts WHERE name=?", (host,)).fetchone()[0]
        c.execute(
            "INSERT INTO findings(host_id, kind, key, severity, title, status, first_seen, last_seen) "
            "VALUES(?,?,?,?,?,?,1.0,2.0)",
            (hid, "health", f"k-{host}-{severity}-{status}", severity, title, status),
        )
        return c.execute(
            "SELECT id FROM findings WHERE host_id=? ORDER BY id DESC LIMIT 1", (hid,)
        ).fetchone()[0]


def portal(s):
    return TestClient(app_admin.create_app(s))


# ---------------------------------------------------------------- 1. error pages --
def test_unknown_route_serves_product_page_with_real_404(hub):
    c = portal(hub)
    for headers in (HTML, {**HTML, **basic()}):
        r = c.get("/nope", headers=headers)
        assert r.status_code == 404
        assert r.headers["content-type"].startswith("text/html")
        assert (
            "Unknown page" in r.text and "It may have been revoked or purged." in r.text
        )
        assert '<a href="/">Back to Fleet</a>' in r.text  # lien de retour
        assert (
            '<aside class="side">' in r.text and "VigiCortex" in r.text
        )  # gabarit produit (base.html)


def test_api_and_non_html_clients_keep_bare_json(hub):
    c = portal(hub)
    r = c.get("/api/v1/nope", headers=HTML)  # /api : JSON nu, meme en Accept HTML
    assert r.status_code == 404 and r.headers["content-type"].startswith(
        "application/json"
    )
    assert r.json() == {"detail": "Not Found"}
    r = c.get("/nope")  # curl-like (*/*) : JSON nu
    assert r.status_code == 404 and r.headers["content-type"].startswith(
        "application/json"
    )


def test_unknown_objects_serve_real_404(hub):
    c = portal(hub)
    h = {**HTML, **basic()}
    for path, what in [
        ("/findings/99999", "finding"),
        ("/hosts/no-such", "host"),
        ("/hosts/no-such/logs", "host"),
    ]:
        r = c.get(path, headers=h)
        assert r.status_code == 404, path
        assert f"Unknown {what}" in r.text and '<a href="/">Back to Fleet</a>' in r.text


def test_notfound_never_leaks_existence(hub):
    enroll_report(hub, "real-host")  # un hote existe, d'autres non
    c = portal(hub)
    h = {**HTML, **basic()}
    a, b = (
        c.get("/hosts/does-not-exist-1", headers=h),
        c.get("/hosts/does-not-exist-2", headers=h),
    )
    assert a.status_code == b.status_code == 404
    assert a.text == b.text  # page generique identique, sans echo du nom
    assert "does-not-exist" not in a.text


def test_auth_statuses_unchanged(hub):
    c = portal(hub)
    assert c.get("/api/v1/findings").status_code == 401  # 401 JSON API, inchange
    assert (
        c.get("/findings", follow_redirects=False).status_code == 303
    )  # portail anonyme -> /login, inchange
    with dbm.session(hub.db_path) as db:
        accounts.create_user(db, "viewer1", PW, "viewer")
    v = portal(hub)
    v.post("/login", data={"username": "viewer1", "password": PW, "next": "/"})
    r = v.get("/enroll")  # viewer -> denied, 403 reel inchange
    assert r.status_code == 403 and "Not allowed" in r.text
    assert "<title>Not allowed · VigiCortex</title>" in r.text


# ---------------------------------------------------------------- 2. page titles --
def test_every_page_overrides_the_title(hub):
    enroll_report(hub, "web-01")
    fid = add_finding(hub, "web-01", "high", title="disk / at 91%")
    c = portal(hub)
    h = basic()
    expected = {
        "/": "Fleet · VigiCortex",
        "/findings": "Findings · VigiCortex",
        f"/findings/{fid}": f"#{fid} disk / at 91% · VigiCortex",
        "/hosts/web-01": "web-01 · VigiCortex",
        "/hosts/web-01/logs": "Logs · web-01 · VigiCortex",
        "/cve": "Who is exposed? · VigiCortex",
        "/enroll": "Add a host · VigiCortex",
        "/digests": "Digests · VigiCortex",
        "/status": "Hub status · VigiCortex",
        "/help": "Documentation · VigiCortex",
        "/account": "My account · VigiCortex",
        "/admin/users": "Accounts · VigiCortex",
        "/admin/tokens": "API tokens · VigiCortex",
    }
    for path, title in expected.items():
        r = c.get(path, headers=h)
        assert r.status_code == 200, path
        assert f"<title>{title}</title>" in r.text, path
    assert (
        "<title>Page not found · VigiCortex</title>"
        in c.get("/nope", headers={**HTML, **h}).text
    )
    assert (
        "<title>Sign in · VigiCortex</title>"
        in TestClient(app_admin.create_app(hub)).get("/login").text
    )


# ---------------------------------------------------------------- 3. contrast --
def _lum(hexcolor):
    h = hexcolor.lstrip("#")
    if len(h) == 3:
        h = "".join(ch * 2 for ch in h)

    def lin(c):
        c /= 255.0
        return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4

    r, g, b = (int(h[i : i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def _ratio(fg, bg):
    hi, lo = sorted((_lum(fg), _lum(bg)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


def _tokens(dark):
    css = (STATIC / "style.css").read_text()
    block = (
        css.split("@media(prefers-color-scheme:dark){:root{", 1)[1]
        if dark
        else css.split(":root{", 1)[1]
    )
    block = block.split("}", 1)[0] if not dark else block.split("}}", 1)[0]
    return dict(re.findall(r"--([\w-]+):([^;}]+)", block))


def test_faint_reaches_aa_on_panels_both_themes():
    light, dark = _tokens(dark=False), _tokens(dark=True)
    for t, name in ((light, "light"), (dark, "dark")):
        assert _ratio(t["faint"], t["panel"]) >= 4.5, (
            name
        )  # contrat du point 3 : fonds panneaux
        assert _ratio(t["muted"], t["panel"]) >= 4.5, (
            name
        )  # --muted recalcule : toujours AA
    side = light.get(
        "side-faint", light["faint"]
    )  # sidebar foncee dans les deux themes
    for t, name in ((light, "light"), (dark, "dark")):
        assert _ratio(side, t["side"]) >= 4.5, name


# ---------------------------------------------------------------- 4. filter selects --
def test_no_auto_submit_left_in_app_js():
    js = (STATIC / "app.js").read_text()
    assert ".submit(" not in js  # WCAG 3.2.2 : plus de rechargement au change


def test_filter_forms_have_an_apply_button(hub):
    enroll_report(hub, "web-01")
    c = portal(hub)
    for path in ("/findings", "/hosts/web-01/logs"):
        form = (
            c.get(path, headers=basic())
            .text.split('class="filters">', 1)[1]
            .split("</form>", 1)[0]
        )
        assert "<button>Apply</button>" in form, path
        assert "noscript" not in form, path  # visible avec et sans JS


def test_filters_still_work_server_side(hub):
    enroll_report(hub, "web-01")
    add_finding(hub, "web-01", "critical", title="critical one")
    add_finding(hub, "web-01", "low", title="low one")
    c = portal(hub)
    page = c.get("/findings?min_severity=critical", headers=basic()).text
    assert (
        "critical one" in page and "low one" not in page
    )  # parite : le GET filtre sans JS
    page = c.get("/findings?status=resolved", headers=basic()).text
    assert "critical one" not in page and "low one" not in page


# ---------------------------------------------------------------- 5. toasts --
def test_toast_live_region(hub):
    page = portal(hub).get("/findings", headers=basic()).text
    assert (
        'id="toasts"' in page
        and 'role="status"' in page
        and 'aria-live="polite"' in page
    )
    js = (STATIC / "app.js").read_text()
    assert 'getElementById("toasts")' in js  # les toasts s'y insèrent
    assert "document.body.appendChild" not in js


# ---------------------------------------------------------------- 6+7+8. fleet --
def test_fleet_bars_show_the_percent_beside_them(hub):
    enroll_report(hub, "web-01")
    with dbm.session(hub.db_path) as c:
        hid = c.execute("SELECT id FROM hosts WHERE name='web-01'").fetchone()[0]
        c.execute(
            "INSERT OR REPLACE INTO host_state(host_id, updated_at, metrics, disks) VALUES(?,?,?,?)",
            (
                hid,
                time.time(),
                json.dumps({"mem_pct": 63.4, "load5": 0.42}),
                json.dumps([{"mount": "/", "used_pct": 93.2}]),
            ),
        )
    page = portal(hub).get("/", headers=basic()).text
    assert (
        '<span class="pct faint">93%</span>' in page
        and '<span class="pct faint">63%</span>' in page
    )
    assert (
        'title="fullest partition: 93%"' in page and 'title="63% used"' in page
    )  # title conserve


def test_fleet_kpi_cards_are_neutral_at_zero(hub):
    enroll_report(hub, "web-01")
    c = portal(hub)
    page = c.get("/", headers=basic()).text
    for sev in ("critical", "high", "medium"):
        assert f'class="card ok" href="/findings?min_severity={sev}"' in page, sev
    add_finding(hub, "web-01", "critical")
    add_finding(hub, "web-01", "high")
    page = c.get("/", headers=basic()).text
    assert 'class="card crit" href="/findings?min_severity=critical"' in page
    assert 'class="card high" href="/findings?min_severity=high"' in page
    assert (
        'class="card ok" href="/findings?min_severity=medium"' in page
    )  # medium toujours a 0


def test_fleet_subtitle_keeps_the_exact_formula(hub):
    enroll_report(hub, "a1")
    enroll_report(hub, "a2")
    page = portal(hub).get("/", headers=basic()).text
    assert re.search(
        r"2 hosts enrolled · 2 reporting · next digest (today|tomorrow) \d{2}:\d{2}",
        page,
    )
    assert "every few minutes" not in page  # plus de phrase contradictoire


# ---------------------------------------------------------------- 9. login refill --
def test_login_refills_username_on_error(hub):
    c = portal(hub)
    r = c.post("/login", data={"username": "admin", "password": "wrong", "next": "/"})
    assert re.search(r'<input id="u"[^>]*value="admin"', r.text)
    r = c.post(
        "/login", data={"username": 'a"b<img>', "password": "wrong", "next": "/"}
    )
    assert (
        'value="a&#34;b&lt;img&gt;"' in r.text and "<img>" not in r.text
    )  # echappe (Jinja: &#34;), jamais brut


def test_login_refills_username_after_exhausted_2fa(hub):
    c = portal(hub)
    c.post("/login", data={"username": "admin", "password": PW, "next": "/account"})
    j = c.post(
        "/api/v1/me/2fa/totp", json={"password": PW}, headers={"X-VC-CSRF": "1"}
    ).json()
    code = accounts.totp(j["secret"], int(time.time() // 30))
    assert c.post(
        "/api/v1/me/2fa/confirm",
        json={"kind": "totp", "code": code},
        headers={"X-VC-CSRF": "1"},
    ).json()["ok"]
    n = portal(hub)
    assert (
        n.post(
            "/login",
            data={"username": "admin", "password": PW, "next": "/"},
            follow_redirects=False,
        )
        .headers["location"]
        .startswith("/login/2fa")
    )
    r = None
    for _ in range(accounts.MAX_ATTEMPTS):
        r = n.post("/login/2fa", data={"code": "000000", "next": "/"})
    assert "Too many wrong codes" in r.text
    assert re.search(
        r'<input id="u"[^>]*value="admin"', r.text
    )  # le nom est repris, l'auth intacte


# ---------------------------------------------------------------- 10. enroll notice --
def test_enroll_notice_has_no_superfluous_parenthesis(hub):
    page = portal(hub).get("/enroll", headers=basic()).text
    assert "The agent is not published by the hub yet" in page
    assert "VC_DIST_DIR" not in page  # notice nue, sans Jinja superflu
