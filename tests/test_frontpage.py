"""The Fleet frontpage: Collect column, degraded-collection banner, digest subtitle, Action
needed panel and its KPI card."""

import base64
import re
import time

import pytest
from conftest import add_admin
from fastapi.testclient import TestClient
from pydantic import ValidationError

from vigicortex import __version__, app_admin, app_ingest, config, security
from vigicortex import db as dbm

PW = "correct horse battery staple"
# fixed wording vc-agent sends when the Docker socket refuses it (client/vc-agent, PermissionError branch)
PERM_DETAIL = (
    "the agent may not use the Docker socket (on purpose: that is root access). Container "
    "logs still arrive with the journald log driver, or give a read-only socket proxy "
    "(--docker-endpoint)"
)


@pytest.fixture()
def hub(tmp_path, monkeypatch):
    monkeypatch.setenv("VC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VC_ALLOW_INSECURE_HTTP", "1")
    monkeypatch.setenv("VC_DISABLE_FEEDS", "1")
    s = config.load()
    s.data_dir.mkdir(parents=True)
    dbm.init(s.db_path)
    add_admin(s, PW)
    return s


def basic():
    return {
        "Authorization": "Basic " + base64.b64encode(f"admin:{PW}".encode()).decode()
    }


def enroll_report(s, name, collection=None):
    """Enroll a host and push one report, optionally with a collection block."""
    machine = "a" * 64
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
    if collection is not None:
        rep["collection"] = collection
    r = ing.post("/api/v1/report", json=rep, headers={"Authorization": "Bearer " + tok})
    assert r.status_code == 200, r.text
    return tok


def collect_of(s):
    r = TestClient(app_admin.create_app(s)).get("/api/v1/hosts", headers=basic())
    assert r.status_code == 200
    return {h["name"]: h["collect"] for h in r.json()["hosts"]}


def test_collection_model_carries_docker_state():
    from vigicortex.models import Report

    r = Report.model_validate(
        {"collection": {"docker": "rootless", "docker_detail": PERM_DETAIL}}
    )
    col = r.collection
    if col is None:
        pytest.fail("collection should survive model_validate")
    assert (col.docker, col.docker_detail) == ("rootless", PERM_DETAIL)
    with pytest.raises(ValidationError):
        Report.model_validate({"collection": {"docker": "bogus"}})


def test_fleet_collect_column_maps_agent_states(hub):
    enroll_report(hub, "dock-ok", {"journal": "ok", "docker": "ok"})
    enroll_report(
        hub,
        "rootless-1",
        {
            "journal": "ok",
            "docker": "rootless",
            "docker_detail": "Docker runs rootless",
        },
    )
    enroll_report(hub, "sock-gone", {"journal": "ok", "docker": "no-socket"})
    enroll_report(
        hub,
        "perm-refused",
        {"journal": "ok", "docker": "error", "docker_detail": PERM_DETAIL},
    )
    enroll_report(hub, "docker-off", {"journal": "ok", "docker": "off"})
    enroll_report(
        hub,
        "plain-error",
        {"journal": "ok", "docker": "error", "docker_detail": "connection refused"},
    )
    enroll_report(hub, "old-agent")  # report without any collection block
    with dbm.session(hub.db_path) as c:  # enrolled, never reported
        c.execute(
            "INSERT INTO hosts(name, token_hash, created_at) VALUES('never-1','tok-never-1',?)",
            (time.time(),),
        )
    hosts = collect_of(hub)
    assert hosts["dock-ok"] == {"chip": "ok", "label": "docker ok", "proxy": False}
    for n in ("rootless-1", "sock-gone", "perm-refused"):
        assert hosts[n] == {"chip": "warn", "label": "journald only", "proxy": True}, n
    for n in ("docker-off", "plain-error", "old-agent", "never-1"):
        assert hosts[n] == {"chip": "warn", "label": "none", "proxy": False}, n
    page = TestClient(app_admin.create_app(hub)).get("/", headers=basic()).text
    assert "<th>Collect</th>" in page
    assert page.count('<span class="chip ok">docker ok</span>') == 1
    assert page.count('<span class="chip warn">journald only</span>') == 3
    assert page.count('<span class="chip warn">none</span>') == 4
    assert "enable-proxy" not in page  # no button that does nothing


def test_fleet_degraded_banner(hub):
    enroll_report(hub, "clean-1", {"docker": "ok"})
    page = TestClient(app_admin.create_app(hub)).get("/", headers=basic()).text
    assert "1 host enrolled · 1 reporting" in page  # singular, no banner
    assert "cannot read Docker logs" not in page and "How it works" not in page
    enroll_report(
        hub, "deg-1", {"docker": "rootless", "docker_detail": "Docker runs rootless"}
    )
    enroll_report(hub, "deg-2", {"docker": "no-socket"})
    page = TestClient(app_admin.create_app(hub)).get("/", headers=basic()).text
    assert "<strong>2 hosts</strong> cannot read Docker logs" in page
    assert '<a href="/help#collect">How it works</a>' in page


def test_fleet_subtitle_next_digest(hub):
    enroll_report(hub, "fresh-1", {"docker": "ok"})
    with dbm.session(hub.db_path) as c:
        c.execute(
            "INSERT INTO hosts(name, token_hash, created_at) VALUES('never-2','tok-never-2',?)",
            (time.time(),),
        )
    page = TestClient(app_admin.create_app(hub)).get("/", headers=basic()).text
    assert re.search(
        r"2 hosts enrolled · 1 reporting · next digest (today|tomorrow) \d{2}:00 UTC",
        page,
    )


@pytest.mark.parametrize(
    "utc_time,expected",
    [
        ("05:59", "today 06:00 UTC"),
        ("06:30", "tomorrow 06:00 UTC"),
        ("23:30", "tomorrow 06:00 UTC"),
    ],
)
def test_next_digest_follows_the_utc_clock_whatever_the_hub_time_zone(
    hub, monkeypatch, utc_time, expected
):
    """The scheduler decides by UTC; a hub in Europe/Paris (UTC+1) must not shift the day."""
    import calendar
    import types

    monkeypatch.setenv("TZ", "Europe/Paris")
    time.tzset()
    try:
        h, m = map(int, utc_time.split(":"))
        frozen = calendar.timegm((2026, 12, 8, h, m, 0))
        fake = types.SimpleNamespace(
            **{k: getattr(time, k) for k in dir(time) if not k.startswith("_")}
        )
        fake.time = lambda: frozen
        fake.localtime = lambda t=None: time.localtime(frozen if t is None else t)
        fake.gmtime = lambda t=None: time.gmtime(frozen if t is None else t)
        monkeypatch.setattr(app_admin, "time", fake)
        assert hub.digest_hour_utc == 6  # the default
        page = TestClient(app_admin.create_app(hub)).get("/", headers=basic()).text
        assert "next digest " + expected in page
    finally:
        monkeypatch.undo()
        time.tzset()


def test_fleet_agent_column_shows_the_version_and_flags_a_differs(hub):
    """[10] the fleet page shows the agent version per host: sober when it equals the hub, flagged
    when it differs (the upgrade is the fix), '?' when no version was ever reported."""
    enroll_report(hub, "same-1")
    enroll_report(hub, "old-1")
    enroll_report(hub, "blank-1")
    with dbm.session(hub.db_path) as c:
        c.execute(
            "UPDATE hosts SET client_version=? WHERE name=?", (__version__, "same-1")
        )
        c.execute("UPDATE hosts SET client_version=? WHERE name=?", ("0.9.0", "old-1"))
        c.execute("UPDATE hosts SET client_version=? WHERE name=?", ("", "blank-1"))
    page = TestClient(app_admin.create_app(hub)).get("/", headers=basic()).text
    assert "<th>Agent</th>" in page

    def row(name):
        return page.split(f'<a href="/hosts/{name}">', 1)[1].split("</tr>", 1)[0]

    assert f">{__version__}<" in row("same-1") and "badge warn" not in row("same-1")
    assert (
        f'<span class="badge warn" title="agent differs from hub {__version__} — run client/vc-deploy '
        'upgrade">≠</span>'
    ) in row("old-1")
    assert ">?<" in row("blank-1")


def test_action_needed_panel_ranks_and_caps(hub):
    now = time.time()
    items = [  # (severity, kind, title, host: None = hub)
        ("critical", "log", "log-rule ssh-bruteforce firing", "h1"),
        ("high", "cve", "openssh-client: 1 CVE fixable", "h2"),
        ("high", "watch", "watch old-bash: exposed", "h2"),
        ("medium", "hub", "Hub feed is stale", None),
        ("medium", "cve", "bash: 2 CVE fixable", "h1"),
        ("medium", "health", "Disk / at 91%", "h1"),
        ("low", "hygiene", "Client hygiene issue: slow-disk", "h1"),
        ("low", "collection", "Container logs: Docker runs rootless", "h1"),
        ("low", "host", "No report for 90 min", "h1"),
        ("info", "health", "Reboot required", "h1"),
    ]
    with dbm.session(hub.db_path) as c:
        c.execute(
            "INSERT INTO hosts(name, token_hash, created_at, last_seen) VALUES('h1','tok-h1',?,?)",
            (now, now),
        )
        c.execute(
            "INSERT INTO hosts(name, token_hash, created_at) VALUES('h2','tok-h2',?)",
            (now,),
        )
        ids = {
            n: c.execute("SELECT id FROM hosts WHERE name=?", (n,)).fetchone()[0]
            for n in ("h1", "h2")
        }
        for i, (sev, kind, title, host) in enumerate(items):
            c.execute(
                "INSERT INTO findings(host_id, kind, key, severity, title, status, first_seen, last_seen) "
                "VALUES(?,?,?,?,?,'open',?,?)",
                (
                    ids[host] if host else None,
                    kind,
                    f"k{i}",
                    sev,
                    title,
                    now - 100 + i,
                    now - 50 + i,
                ),
            )
    page = TestClient(app_admin.create_app(hub)).get("/", headers=basic()).text
    panel = page.split('<h2 id="action-needed">')[1].split("top items —")[0]
    # severity rank first, then recency (the existing findings order): the two oldest/info items drop out
    expected = [
        "log-rule ssh-bruteforce firing",
        "watch old-bash: exposed",
        "openssh-client: 1 CVE fixable",
        "Disk / at 91%",
        "bash: 2 CVE fixable",
        "Hub feed is stale",
        "No report for 90 min",
        "Container logs: Docker runs rootless",
    ]
    pos = [panel.index(t) for t in expected]
    assert pos == sorted(pos)
    assert (
        "Client hygiene issue: slow-disk" not in panel
        and "Reboot required" not in panel
    )
    assert panel.count("<tr>") == 8  # cap
    assert '<span class="sev sev-critical">critical</span>' in panel
    assert (
        '<span class="sev sev-medium">med</span>' in panel
    )  # short label, not "medium"
    assert (
        '<span class="faint">h1</span>' in panel
        and '<span class="faint">h2</span>' in panel
    )
    assert '<span class="faint">hub</span>' in panel  # hostless finding
    # one informational anchor per row: update -> host, command/docs -> docs anchors
    assert '<a class="btn small primary" href="/hosts/h2">update</a>' in panel
    assert '<a class="btn small" href="/help#collect">command</a>' in panel
    assert '<a class="btn small" href="/help#tasks">docs</a>' in panel
    assert (
        '<a class="card high" href="#action-needed"><div class="k">Action needed</div><div class="v">10</div>'
        in page
    )  # every open finding, not the 8 listed
    assert 'top items — <a href="/findings">see Findings</a> for the full list' in page


def test_action_needed_empty_state(hub):
    page = TestClient(app_admin.create_app(hub)).get("/", headers=basic()).text
    assert "Nothing needs action." in page
    assert (
        '<a class="card ok" href="#action-needed"><div class="k">Action needed</div><div class="v">0</div>'
        in page
    )
