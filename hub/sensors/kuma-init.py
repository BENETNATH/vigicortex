#!/usr/bin/env python3
"""Init idempotente du capteur Kuma (compte admin + clé API « digest »).

À lancer une fois sur le hub (VM pro) avec le venv d'enrollment (python-socketio).
Stocker la clé imprimée dans l'env du hub (WT_KUMA_API_KEY) pour le scraping
/metrics par Hermes.

Usage:
  WT_KUMA_PASSWORD=<pass> .venv-enrollment/bin/python kuma-init.py \
      [--url http://127.0.0.1:8793] [--user admin] [--key-name digest]
"""
import argparse
import os
import time

import socketio


def main() -> None:
    ap = argparse.ArgumentParser(description="Init idempotente Kuma (compte + clé API)")
    ap.add_argument("--url", default=os.environ.get("WT_KUMA_URL", "http://127.0.0.1:8793"))
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", default=os.environ.get("WT_KUMA_PASSWORD"))
    ap.add_argument("--key-name", default="digest")
    a = ap.parse_args()
    if not a.password:
        raise SystemExit("WT_KUMA_PASSWORD (ou --password) requis")

    sio = socketio.Client()
    sio.connect(a.url, transports=["websocket", "polling"], wait_timeout=20)
    try:
        if sio.call("needSetup", timeout=20) is True:
            sio.call("setup", (a.user, a.password), timeout=30)
            print("compte: créé")
        else:
            print("compte: existe déjà")
        r = sio.call("login", {"username": a.user, "password": a.password}, timeout=20)
        if not r.get("ok"):
            raise SystemExit(f"login échoué: {r.get('msg')}")

        state = {"keys": []}

        def on_api_key_list(keys):
            state["keys"] = keys

        sio.on("apiKeyList", on_api_key_list)
        sio.call("getAPIKeyList", timeout=20)
        time.sleep(1.0)  # l'événement apiKeyList est asynchrone
        existing = [k for k in state["keys"] if k.get("name") == a.key_name]
        if existing:
            print(f"clé API « {a.key_name} »: existe déjà (id {existing[0].get('id')})")
        else:
            r = sio.call("addAPIKey", {"name": a.key_name, "active": True, "expires": None}, timeout=20)
            if not r.get("ok"):
                raise SystemExit(f"addAPIKey échoué: {r.get('msg')}")
            print(f"clé API « {a.key_name} »: créée — stocker dans l'env du hub (WT_KUMA_API_KEY):")
            print(r.get("key"))
    finally:
        sio.disconnect()


if __name__ == "__main__":
    main()
