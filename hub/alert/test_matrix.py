"""Unit tests du canal Matrix (hub/alert/matrix.py).

Un homeserver local (http.server, port éphémère) émule l'API client Matrix
(login par mot de passe, lookup d'alias, send) — aucun réseau réel.
Couvre : config absente, envoi (room ID et alias), erreurs login/send,
troncature du corps.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import matrix  # noqa: E402


class _Homeserver(BaseHTTPRequestHandler):
    """Émule : login, lookup alias, send. ``fail_login``/``fail_send``
    forcent un 403/404 pour tester les erreurs."""

    server_version = "FakeMatrix/1"

    def log_message(self, format, *args):
        pass

    def _json(self, code, payload):
        body = json.dumps(payload).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(n) or b"{}")
        srv = self.server
        srv.requests.append(("POST", self.path, payload))
        if srv.fail_login:
            self._json(403, {"errcode": "M_FORBIDDEN", "error": "bad password"})
        else:
            self._json(200, {"access_token": "tok-123", "user_id": "@bot:test.local"})

    def do_GET(self):
        srv = self.server
        srv.requests.append(("GET", self.path, self.headers.get("Authorization", "")))
        if self.path.startswith("/_matrix/client/v3/directory/lookup/"):
            self._json(200, {"room_id": "!r:test.local"})
        else:
            self._json(404, {"errcode": "M_NOT_FOUND"})

    def do_PUT(self):
        n = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(n) or b"{}")
        srv = self.server
        srv.requests.append(("PUT", self.path, payload))
        if srv.fail_send:
            self._json(404, {"errcode": "M_NOT_FOUND", "error": "unknown room"})
        else:
            self._json(200, {"event_id": "$evt-1:test.local"})


class _FakeMatrixServer(HTTPServer):
    """HTTPServer avec l'état de l'émulation (attribus typés)."""

    def __init__(self, addr):
        super().__init__(addr, _Homeserver)
        self.fail_login: bool = False
        self.fail_send: bool = False
        self.requests: list = []


def _start(monkeypatch):
    httpd = _FakeMatrixServer(("127.0.0.1", 0))
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}"
    monkeypatch.setenv("MATRIX_URL", url)
    monkeypatch.setenv("MATRIX_USER", "bot")
    monkeypatch.setenv("MATRIX_PASSWORD", "pw")
    monkeypatch.setenv("MATRIX_ROOM", "!r:test.local")
    return httpd


def test_not_configured_raises(monkeypatch):
    monkeypatch.delenv("MATRIX_URL", raising=False)
    try:
        matrix.post("hello")
        assert False, "devait lever"
    except RuntimeError as e:
        assert "non configuré" in str(e)


def test_post_success_room_id(monkeypatch):
    httpd = _start(monkeypatch)
    matrix.post("ALERTE test")
    kinds = [(m, p) for m, p, _ in httpd.requests]
    assert ("POST", "/_matrix/client/v3/login") in kinds
    puts = [p for m, p, _ in httpd.requests if m == "PUT"]
    assert len(puts) == 1
    assert puts[0].startswith("/_matrix/client/v3/rooms/!r%3Atest.local/send/m.room.message/")
    payload = httpd.requests[-1][2]
    assert payload["body"] == "ALERTE test" and payload["msgtype"] == "m.text"
    httpd.shutdown()


def test_post_resolves_alias(monkeypatch):
    httpd = _start(monkeypatch)
    monkeypatch.setenv("MATRIX_ROOM", "#watchtower:test.local")
    matrix.post("ALERTE alias")
    gets = [p for m, p, _ in httpd.requests if m == "GET"]
    assert any("directory/lookup/" in p for p in gets)
    puts = [p for m, p, _ in httpd.requests if m == "PUT"]
    assert len(puts) == 1 and "!r%3Atest.local" in puts[0]
    httpd.shutdown()


def test_login_failure_raises(monkeypatch):
    httpd = _start(monkeypatch)
    httpd.fail_login = True
    try:
        matrix.post("x")
        assert False, "devait lever"
    except RuntimeError as e:
        assert "403" in str(e)
    assert all(m != "PUT" for m, _, _ in httpd.requests)  # pas d'envoi sans token
    httpd.shutdown()


def test_send_failure_raises(monkeypatch):
    httpd = _start(monkeypatch)
    httpd.fail_send = True
    try:
        matrix.post("x")
        assert False, "devait lever"
    except RuntimeError as e:
        assert "404" in str(e)
    httpd.shutdown()


def test_body_truncated(monkeypatch):
    httpd = _start(monkeypatch)
    matrix.post("x" * 5000)
    payload = httpd.requests[-1][2]
    assert len(payload["body"]) == 4000
    httpd.shutdown()
