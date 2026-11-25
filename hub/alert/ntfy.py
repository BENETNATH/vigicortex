#!/usr/bin/env python3
"""Canal de repli ntfy (D30) — serveur public ntfy.sh, POST HTTPS simple.

Chaine de livraison : email (mail.py, primaire) → ntfy (SI configuré) →
Matrix (matrix.py) dernier recours. Ce module est appelé par
channels.deliver_parallel() — EN PARALLÈLE de l'email (D33) : les deux
partent toujours, un serveur mail peut accepter (250) sans livrer, sans
bounce — une chaine de repli ne se déclencherait jamais.

Variables d'env (alert.env, synchronisées par hub-deploy.sh depuis l'env
opérateur, VIGICORTEX_ENV_FILE) :
  NTFY_URL    serveur, défaut https://ntfy.sh (serveur public)
  NTFY_TOPIC  requis : l'adresse du topic (long, aléatoire, non devinable) —
              le topic EST la credential d'accès (pas d'auth séparée).

Le topic est choisi long/aléatoire : quiconque connaît le topic peut lire
les alertes. Le contenu = le message d'alerte (aucun secret, comme l'email).
Pure stdlib, best-effort comme mail/matrix : une panne = exception, le
caller garde l'item pending ou tente le canal suivant.
"""
from __future__ import annotations
import os
import unicodedata
import urllib.request

DEFAULT_URL = "https://ntfy.sh"
MAX_LEN = 4000  # borné comme matrix : pas d'envoi qui sature le serveur public
_TIMEOUT_S = 20


def configured() -> bool:
    return bool(os.environ.get("NTFY_TOPIC", "").strip())


def _url_base() -> str:
    return (os.environ.get("NTFY_URL") or DEFAULT_URL).rstrip("/")


def _ascii_title(subject: str, fallback: str = "VigiCortex") -> str:
    """Sujet ASCII-securise (NFKD, ignore) pour le header Title (latin-1)."""
    v = unicodedata.normalize("NFKD", subject).encode("ascii", "ignore").decode()
    return " ".join(v.split()) or fallback


def post(text: str, subject: str = "VigiCortex") -> None:
    """Envoie le texte dans le topic. Lève si le canal est down."""
    topic = os.environ.get("NTFY_TOPIC", "").strip()
    if not topic:
        raise ValueError("NTFY_TOPIC indéfini — canal ntfy non configuré")
    req = urllib.request.Request(
        f"{_url_base()}/{topic}",
        data=text[:MAX_LEN].encode("utf-8"),
        headers={"Title": _ascii_title(subject), "Priority": "3",
                 "Content-Type": "text/plain; charset=utf-8"},
        method="POST")
    with urllib.request.urlopen(req, timeout=_TIMEOUT_S) as r:
        if r.status not in (200, 201):
            raise OSError(f"ntfy : statut inattendu {r.status}")


def check() -> None:
    """Smoke : config + endpoint joignable (aucune alerte envoyée)."""
    if not configured():
        print("NTFY_TOPIC indéfini — canal ntfy non configuré "
              "(chaine email → Matrix)")
        return
    try:
        with urllib.request.urlopen(_url_base(), timeout=_TIMEOUT_S) as r:
            ok = r.status in (200, 204)
    except Exception as e:
        print(f"NTFY_ENDPOINT      : KO ({e}) — le canal serait down")
        return
    print(f"NTFY_ENDPOINT      : ok ({_url_base()}, statut {r.status})")
    print(f"NTFY_TOPIC         : configuré ({len(os.environ['NTFY_TOPIC'])} caractères)")
    print("smoke ntfy : OK — le canal de repli est prêt")


if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "check":
        check()
    else:
        print("usage: ntfy.py check")
