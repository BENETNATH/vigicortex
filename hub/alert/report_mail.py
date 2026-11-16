#!/usr/bin/env python3
"""Watchtower — digest périodique par email (état des lieux, horaire/quotidien).

Envoie le rapport croisé FR (digest + Kuma optionnel) par email : l'« état des
lieux » qui remplace le flux du groupe RC. Par défaut, ne s'exprime QUE quand
quelque chose a changé (nouveau risque, alerte disque, changement d'état,
nouveau/disparu host) — pour ne pas spamer. `--always` force l'envoi (la
fréquence du timer est alors l'anti-spam).

Pure stdlib. Variables email : voir mail.py (EMAIL_*, WATCHTOWER_ALERT_TO).

Usage :
  report_mail.py run --data-dir <dir> [--kuma-url ... --kuma-key ...]
                     [--always] [--dry-run]
"""
import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(_HERE, "..", "digest"))
sys.path.insert(0, os.path.join(_HERE, "..", "report"))

import mail    # noqa: E402
import digest  # noqa: E402
import actor   # noqa: E402  (hub/report/actor.py)


def _read_last(data_dir: str):
    p = os.path.join(data_dir, "_last_report.json")
    try:
        with open(p) as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _notable(diff) -> bool:
    """Vrai si le diff contient un changement notable (sinon : silencieux)."""
    if not diff:
        return False
    if diff.get("new_risks") or diff.get("new_disk_alerts"):
        return True
    if diff.get("new_hosts") or diff.get("gone_hosts"):
        return True
    if any(c.get("to") == "down" for c in diff.get("state_changes", [])):
        return True
    return False


def run(data_dir: str, kuma_down=None, always: bool = False, dry_run: bool = False,
        send_fn=None) -> int:
    """Un tour : décider (changement notable ?), produire le rapport FR, envoyer.

    Retourne 0 (y compris « silencieux ») ; 1 si l'envoi a échoué techniquement."""
    if send_fn is None:
        send_fn = lambda text, subject: mail.send(subject, text, level="warn")

    if not always:
        curr = digest.inject_hub(digest.build_report(data_dir))
        diff = digest.diff_reports(_read_last(data_dir), curr)
        if not _notable(diff):
            print("report_mail : rien de notable depuis le dernier rapport — silencieux")
            return 0

    text = actor.fr_report(data_dir, kuma_down=kuma_down)
    subject = "[watchtower] digest — état des lieux"
    if dry_run:
        print("[dry-run] email qui serait envoyé :")
        print(text)
        return 0
    try:
        to = send_fn(text, subject)
        print(f"report_mail : digest envoyé à {len(to) if to else '?'} destinataire(s)")
        return 0
    except Exception as e:
        print(f"[warn] report_mail : {e}", file=sys.stderr)
        return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Digest périodique par email (FR)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="un tour : état des lieux par email")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--kuma-url", default=None)
    p.add_argument("--kuma-key", default=None)
    p.add_argument("--always", action="store_true",
                   help="envoie même sans changement notable (le timer dose)")
    p.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.data_dir):
        print(f"[error] data-dir introuvable : {args.data_dir}", file=sys.stderr)
        return 1
    kuma_down = None
    if args.kuma_url and args.kuma_key:
        try:
            kuma_down = actor.kuma_down_monitors(
                actor.kuma_metrics(args.kuma_url, args.kuma_key))
        except Exception as e:
            print(f"[warn] Kuma injoignable : {e}", file=sys.stderr)
    return run(args.data_dir, kuma_down=kuma_down, always=args.always,
               dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
