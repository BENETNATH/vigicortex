"""Tests du canal ntfy (hub/alert/ntfy.py) et de la chaine de repli
(hub/alert/channels.py) — D30.

ntfy.sh (serveur public) : POST texte plain vers /<topic>, headers
Title/Priority. Le topic EST la credential (long, aléatoire). Chaine de
repli : ntfy (si NTFY_TOPIC) → Matrix ; tous down → exception (le caller
garde l'item pending). Jamais de réseau réel : urlopen/matrix.post sont
injectés.
"""
import json
import sys
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import channels   # noqa: E402
import matrix     # noqa: E402
import ntfy       # noqa: E402

TOPIC = "watchtower-test-topic-24chars-abcd"


def _resp(status=200):
    class _R:
        def __init__(self, status):
            self.status = status
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
    return _R(status)


def test_ntfy_post_url_body_and_headers(tmp_path, monkeypatch):
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    captured = {}

    def fake_urlopen(req, timeout=None):
        captured["url"] = req.full_url
        captured["body"] = req.data.decode("utf-8")
        captured["method"] = req.get_method()
        captured["title"] = req.get_header("Title")
        captured["priority"] = req.get_header("Priority")
        return _resp(200)

    monkeypatch.setattr(ntfy.urllib.request, "urlopen", fake_urlopen)
    ntfy.post("hello alerte", subject="Watchtower — santé")
    assert captured["url"] == f"{ntfy.DEFAULT_URL}/{TOPIC}"
    assert captured["body"] == "hello alerte"
    assert captured["method"] == "POST"
    assert captured["title"] == "Watchtower — santé"
    assert captured["priority"] == "3"


def test_ntfy_post_uses_ntfy_url_env(tmp_path, monkeypatch):
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    monkeypatch.setenv("NTFY_URL", "https://ntfy.mondomaine.org/")
    captured = {}
    monkeypatch.setattr(ntfy.urllib.request, "urlopen",
                        lambda req, timeout=None: (captured.update(url=req.full_url) or _resp(200)))
    ntfy.post("x")
    assert captured["url"] == f"https://ntfy.mondomaine.org/{TOPIC}"  # slash final stripé


def test_ntfy_post_truncates_long_body(tmp_path, monkeypatch):
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    captured = {}
    monkeypatch.setattr(ntfy.urllib.request, "urlopen",
                        lambda req, timeout=None: (captured.update(body=req.data) or _resp(200)))
    ntfy.post("A" * (ntfy.MAX_LEN + 500))
    assert len(captured["body"]) == ntfy.MAX_LEN


def test_ntfy_post_unexpected_status_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    monkeypatch.setattr(ntfy.urllib.request, "urlopen", lambda *a, **k: _resp(503))
    with pytest.raises(OSError):
        ntfy.post("x")


def test_ntfy_post_not_configured_raises(tmp_path, monkeypatch):
    monkeypatch.delenv("NTFY_TOPIC", raising=False)
    with pytest.raises(ValueError):
        ntfy.post("x")


def test_ntfy_configured():
    import os
    os.environ.pop("NTFY_TOPIC", None)
    assert ntfy.configured() is False
    os.environ["NTFY_TOPIC"] = TOPIC
    try:
        assert ntfy.configured() is True
    finally:
        del os.environ["NTFY_TOPIC"]


# ------------------------------------------------ chaine de repli (D30) ----
def _spy_matrix(monkeypatch):
    calls = []
    monkeypatch.setattr(matrix, "post", lambda text, subject="watchtower": calls.append(text))
    return calls


def test_fallback_ntfy_first_when_configured(tmp_path, monkeypatch):
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    mx = _spy_matrix(monkeypatch)
    ntfy_calls = []
    monkeypatch.setattr(ntfy, "post", lambda text, subject="Watchtower": ntfy_calls.append(text))
    channels.fallback_post("alerte A", "Watchtower")
    assert ntfy_calls == ["alerte A"] and mx == []  # Matrix jamais tenté


def test_fallback_ntfy_down_then_matrix(tmp_path, monkeypatch):
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    mx = _spy_matrix(monkeypatch)
    def down(text, subject="Watchtower"):
        raise OSError("ntfy down")
    monkeypatch.setattr(ntfy, "post", down)
    channels.fallback_post("alerte B")
    assert mx == ["alerte B"]  # la chaine retombe sur Matrix


def test_fallback_ntfy_unconfigured_goes_to_matrix(tmp_path, monkeypatch):
    monkeypatch.delenv("NTFY_TOPIC", raising=False)
    mx = _spy_matrix(monkeypatch)
    channels.fallback_post("alerte C")
    assert mx == ["alerte C"]


def test_fallback_all_down_raises(tmp_path, monkeypatch):
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    def down_n(text, subject="Watchtower"):
        raise OSError("ntfy down")
    def down_m(text, subject="watchtower"):
        raise OSError("matrix down")
    monkeypatch.setattr(ntfy, "post", down_n)
    monkeypatch.setattr(matrix, "post", down_m)
    with pytest.raises(OSError):
        channels.fallback_post("alerte D")
