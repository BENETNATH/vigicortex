import importlib.machinery
import importlib.util
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def load_agent():
    path = str(ROOT / "client" / "vc-agent")
    loader = importlib.machinery.SourceFileLoader("vc_agent", path)
    spec = importlib.util.spec_from_loader("vc_agent", loader)
    if spec is None:
        pytest.fail("spec_from_loader returned no spec for vc_agent")
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture()
def agent(tmp_path, monkeypatch):
    mod = load_agent()
    etc, state = tmp_path / "etc", tmp_path / "state"
    etc.mkdir()
    state.mkdir()
    monkeypatch.setattr(mod, "ETC", str(etc))
    monkeypatch.setattr(mod, "STATE_DIR", str(state))
    monkeypatch.setattr(mod, "CONF_PATH", str(etc / "agent.conf"))
    monkeypatch.setattr(mod, "TOKEN_PATH", str(etc / "token"))
    monkeypatch.setattr(mod, "CA_PATH", str(etc / "ca.pem"))
    monkeypatch.setattr(mod, "STATE_PATH", str(state / "state.json"))
    return mod


@pytest.fixture()
def settings(tmp_path, monkeypatch):
    from vigicortex import config

    monkeypatch.setenv("VC_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VC_ALLOW_INSECURE_HTTP", "1")
    monkeypatch.setenv("VC_DISABLE_FEEDS", "1")
    monkeypatch.setenv("VC_OPERATOR_PASSWORD_HASH", "")
    s = config.load()
    s.data_dir.mkdir(parents=True, exist_ok=True)
    from vigicortex import db

    db.init(s.db_path)
    return s


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def live_ingest(settings):
    """Real uvicorn serving the ingest app on loopback (what clients talk to)."""
    import uvicorn

    from vigicortex import app_ingest

    port = free_port()
    cfg = uvicorn.Config(
        app_ingest.create_app(settings),
        host="127.0.0.1",
        port=port,
        log_level="error",
        access_log=False,
    )
    srv = uvicorn.Server(cfg)
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield f"http://127.0.0.1:{port}", settings
    srv.should_exit = True
    t.join(timeout=5)
