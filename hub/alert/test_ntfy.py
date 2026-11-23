"""Tests du canal ntfy (hub/alert/ntfy.py) et de la livraison parallèle
(hub/alert/channels.py) — D30 puis D33.

ntfy.sh (serveur public) : POST texte plain vers /<topic>, headers
Title/Priority. Le topic EST la credential (long, aléatoire). D33 :
email + ntfy partent EN PARALLÈLE (un serveur mail peut accepter 250
sans livrer, sans bounce — un repli conditionnel ne se déclencherait
jamais) ; Matrix = dernier recours si les deux lèvent ; tous down →
liste vide (le caller garde l'item pending). Jamais de réseau réel :
urlopen/matrix.post sont injectés.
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

TOPIC = "vigicortex-test-topic-24chars-abcd"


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
    ntfy.post("hello alerte", subject="VigiCortex — santé")
    assert captured["url"] == f"{ntfy.DEFAULT_URL}/{TOPIC}"
    assert captured["body"] == "hello alerte"
    assert captured["method"] == "POST"
    assert captured["title"] == "VigiCortex sante"  # titre ASCII-securise
    assert captured["title"].encode("ascii")  # header latin-1 encodable
    assert captured["priority"] == "3"


def test_ntfy_post_subject_with_emdash_ascii_header(tmp_path, monkeypatch):
    """Regressif (20/11) : tiret-em dans le sujet = erreur latin-1 du header
    urllib en prod (le corps UTF-8 passe bien). Le header doit rester ASCII ;
    le corps passe intact."""
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    captured = {}
    monkeypatch.setattr(ntfy.urllib.request, "urlopen",
                        lambda req, timeout=None: (captured.update(title=req.get_header("Title"), body=req.data) or _resp(200)))
    subject = "[vigicortex] 245 CVE actionnable — serv-ics-tools-p-01"
    ntfy.post("corps avec accents é à ç", subject=subject)
    title = captured["title"]
    title.encode("ascii")  # encodable latin-1
    assert "—" not in title
    assert title == "[vigicortex] 245 CVE actionnable serv-ics-tools-p-01"
    assert captured["body"].decode("utf-8") == "corps avec accents é à ç"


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


# ---------------------------------------- livraison parallèle (D33) ----
def _spy_matrix(monkeypatch):
    calls = []
    monkeypatch.setattr(matrix, "post", lambda text, subject="vigicortex": calls.append(text))
    return calls


def test_parallel_both_sent_when_both_ok(tmp_path, monkeypatch):
    """D33 : email OK + ntfy configuré → les DEUX partent (pas une chaine)."""
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    mx = _spy_matrix(monkeypatch)
    sent = []
    monkeypatch.setattr(ntfy, "post", lambda text, subject="VigiCortex": sent.append(text))
    via = channels.deliver_parallel(lambda t, s: None, "alerte", "VigiCortex")
    assert via == ["smtp", "ntfy"]
    assert sent == ["alerte"] and mx == []  # Matrix jamais tenté


def test_parallel_email_down_ntfy_still_sends(tmp_path, monkeypatch):
    """D33 : email down → ntfy part quand même (parallèle), pas de matrix."""
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    mx = _spy_matrix(monkeypatch)
    sent = []
    monkeypatch.setattr(ntfy, "post", lambda text, subject="VigiCortex": sent.append(text))
    def down(t, s):
        raise OSError("SMTP a accepté mais perdra sans bounce")
    via = channels.deliver_parallel(down, "alerte")
    assert via == ["ntfy"]
    assert sent == ["alerte"] and mx == []


def test_parallel_ntfy_down_email_ok(tmp_path, monkeypatch):
    """D33 : ntfy down, email OK → email seul, pas de matrix."""
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    mx = _spy_matrix(monkeypatch)
    def down(t, s):
        raise OSError("ntfy down")
    via = channels.deliver_parallel(lambda t, s: None, "alerte", ntfy_fn=down)
    assert via == ["smtp"] and mx == []


def test_parallel_all_down_last_resort_matrix(tmp_path, monkeypatch):
    """D33 : email + ntfy down → matrix dernier recours."""
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    mx = _spy_matrix(monkeypatch)
    def down(t, s):
        raise OSError("down")
    via = channels.deliver_parallel(down, "alerte", ntfy_fn=down)
    assert via == ["matrix"] and mx == ["alerte"]


def test_parallel_all_down_returns_empty(tmp_path, monkeypatch):
    """D33 : tous les canaux down → liste vide (le caller garde pending)."""
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    def down(t, s):
        raise OSError("down")
    via = channels.deliver_parallel(down, "alerte", ntfy_fn=down, last_resort_fn=down)
    assert via == []


def test_parallel_ntfy_unconfigured_skipped(tmp_path, monkeypatch):
    """D33 : pas de NTFY_TOPIC → le canal ntfy n'est pas tenté (ni averti)."""
    monkeypatch.delenv("NTFY_TOPIC", raising=False)
    mx = _spy_matrix(monkeypatch)
    via = channels.deliver_parallel(lambda t, s: None, "alerte")
    assert via == ["smtp"] and mx == []


def test_parallel_truly_concurrent(tmp_path, monkeypatch):
    """MOYEN-13c : « parallèle » au sens fort — les deux canaux S'EXÉCUTENT
    SIMULTANÉMENT (ThreadPoolExecutor), pas en succession déguisée : le
    temps total est le max des deux, pas leur somme."""
    import time
    monkeypatch.setenv("NTFY_TOPIC", TOPIC)
    _spy_matrix(monkeypatch)
    sent = []
    def slow_ntfy(text, subject="VigiCortex"):
        time.sleep(0.15)
        sent.append(text)
    monkeypatch.setattr(ntfy, "post", slow_ntfy)
    def slow_email(t, s):
        time.sleep(0.15)
    # séquentiel : ≥ 0,30 s ; parallèle : ~0,15 s
    t0 = time.monotonic()
    via = channels.deliver_parallel(slow_email, "alerte")
    dt = time.monotonic() - t0
    assert via == ["smtp", "ntfy"]          # ordre d'insertion conservé
    assert sent == ["alerte"]
    assert dt < 0.3, f"exécution séquentielle détectée ({dt:.2f} s ≥ 0,30 s)"
