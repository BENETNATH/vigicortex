#!/usr/bin/env python3
"""VigiCortex — canal d'alerte Matrix (repli email), partagé.

Repli de livraison des alertes quand l'email est down/non configuré
(D21 : Matrix remplace Rocket.Chat). Un seul module, réutilisé par les
notificateurs (notify.py, disk_alert.py). Pure stdlib (urllib) — aucune
dépendance additionnelle.

Variables d'env (EnvironmentFile alert.env — jamais dans les logs) :
  MATRIX_URL      homeserver, ex. https://matrix.example.org
  MATRIX_USER     identifiant local, ex. bot-vigicortex
  MATRIX_PASSWORD mot de passe (ou mot de passe applicatif)
  MATRIX_ROOM     room ID (« !xyz:serveur ») ou alias (« #vigicortex:serveur »)

Un run = login + envoi du message : stateless, pas de token persistant
(les notificateurs tournent toutes les 15 min — un login par envoi est
négligeable, et aucun secret de plus à poser au disque).

Design : best-effort — ``post()`` lève une exception si le homeserver est
down / mal configuré ; l'appelant décide (pending/retry). Un homeserver
indisponible ne doit JAMAIS bloquer un job.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
import uuid

HOST = "MATRIX_URL"
USER = "MATRIX_USER"
PASS = "MATRIX_PASSWORD"
ROOM = "MATRIX_ROOM"

_TIMEOUT_S = 10


def configured() -> bool:
    """True si le minimum est présent : homeserver, compte, room."""
    return all(os.environ.get(k) for k in (HOST, USER, PASS, ROOM))


def _request(url: str, method: str, payload: dict | None, token: str = ""):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=_TIMEOUT_S) as r:
        return json.loads(r.read().decode() or "{}")


def _login() -> str:
    """Login par mot de passe (m.login.password) -> access_token."""
    base = os.environ[HOST].rstrip("/")
    body = {
        "type": "m.login.password",
        "identifier": {"type": "m.id.user", "user": os.environ[USER]},
        "password": os.environ[PASS],
    }
    try:
        res = _request(base + "/_matrix/client/v3/login", "POST", body)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Matrix login : HTTP {e.code}") from e
    token = res.get("access_token", "")
    if not token:
        raise RuntimeError("Matrix login : pas de access_token")
    return token


def _room_id(token: str) -> str:
    """Room ID ; résout un alias « #…:serveur » via le directory."""
    room = os.environ[ROOM].strip()
    if not room.startswith("!"):
        base = os.environ[HOST].rstrip("/")
        alias = urllib.parse.quote(room, safe="#")
        try:
            res = _request(
                base + f"/_matrix/client/v3/directory/lookup/{alias}",
                "GET", None, token=token)
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Matrix lookup alias {room} : HTTP {e.code}") from e
        room = res.get("room_id", "")
        if not room:
            raise RuntimeError(f"Matrix : alias {room} non résolu")
    return room


def post(text: str, subject: str = "vigicortex") -> None:
    """Publie ``text`` dans la room. Lève si le homeserver est down / non
    configuré — l'appelant gère le retry. Le corps est borné à ~4000
    caractères (plafond pragmatique ; les alertes vigicortex sont courtes)."""
    if not configured():
        raise RuntimeError("Matrix non configuré (MATRIX_URL/USER/PASSWORD/ROOM)")
    token = _login()
    room = _room_id(token)
    base = os.environ[HOST].rstrip("/")
    # Convention Matrix : « ! » brut, « : » encodé (ex. !xyz%3Aserveur).
    rid = urllib.parse.quote(room, safe="!")
    txn = f"vc_{uuid.uuid4().hex}"
    body = {
        "msgtype": "m.text",
        "body": text[:4000],
        "m.new_content": {"body": text[:4000], "msgtype": "m.text"},
    }
    try:
        _request(
            base + f"/_matrix/client/v3/rooms/{rid}/send/m.room.message/{txn}",
            "PUT", body, token=token)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Matrix send : HTTP {e.code}") from e


def main(argv=None) -> int:
    """Self-test : ``matrix.py check`` vérifie la config sans envoyer."""
    import sys
    print(f"{'MATRIX_URL'      : <20}: "
          + (os.environ.get(HOST) or "à compléter"))
    print(f"{'MATRIX_USER'     : <20}: "
          + (os.environ.get(USER) or "à compléter"))
    print(f"{'MATRIX_PASSWORD' : <20}: "
          + ("défini" if os.environ.get(PASS) else "à compléter"))
    print(f"{'MATRIX_ROOM'     : <20}: "
          + (os.environ.get(ROOM) or "à compléter"))
    print("configurée" if configured() else "NON configurée (repli inactif)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
