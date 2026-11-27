#!/usr/bin/env python3
"""VigiCortex — digest périodique (état des lieux, horaire/quotidien) —
livraison gated.

STAGE le brouillon du rapport croisé FR (digest + santé hub via l'analyse)
en item gate (kind "report") — rien n'est envoyé : l'agent approuve
(deliver) ou écarte (dismiss) le brouillon ; filet de sécurité : un rapport
non révisé depuis 2 h (SLA) part automatiquement avec la mention « non
révisé par l'agent (SLA) » (comportement de secours, jamais de perte).
Par défaut, ne s'exprime QUE quand quelque chose a changé (nouveau risque,
alerte disque, changement d'état, nouveau/disparu host) — pour ne pas
stager du spam. `--always` force le stage (la fréquence du timer est
alors l'anti-spam).

Pure stdlib. Variables email : voir mail.py (EMAIL_*, VIGICORTEX_ALERT_TO).

Usage :
  report_mail.py run --data-dir <dir> [--always] [--dry-run]
"""
import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
sys.path.insert(0, os.path.join(_HERE, "..", "digest"))
sys.path.insert(0, os.path.join(_HERE, "..", "report"))

import gate    # noqa: E402
import digest  # noqa: E402
import actor   # noqa: E402  (hub/report/actor.py)


def _read_last(data_dir: str):
    """La baseline du RAPPORT MAIL (audit CRITIQUE-8) — pas la baseline du
    digest horaire (_last_report.json) : sinon le run horaire du digest
    annulerait le diff du rapport quotidien."""
    p = os.path.join(data_dir, digest.MAIL_LAST_REPORT_REL)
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
    # Reboot (D29) : le passage À requis est notable (obligation nouvelle) ;
    # la levée seule ne stage pas le rapport — l'alerte de levée du notifieur
    # santé l'a déjà signalée.
    if any(c.get("to") for c in diff.get("reboot_changes", [])):
        return True
    # Capacité (D32) : une prévision franchit le seuil d'alerte (< 7 j avant
    # warn) — notable (les cleared_capacity_alerts ne le sont pas).
    if diff.get("new_capacity_alerts"):
        return True
    return False


def run(data_dir: str, always: bool = False, dry_run: bool = False,
        now: float | None = None) -> int:
    """Un tour : décider (changement notable ?), produire le rapport FR,
    STAGER le brouillon en item gate (kind "report") — rien n'est envoyé.

    Retourne 0 (y compris « silencieux ») ; 1 si le stage a échoué
    techniquement.

    La baseline MAIL (`_last_mail_report.json`) est mise à jour UNIQUEMENT au
    stage réussi (pas en dry-run, pas en échec de stage — le rapport suivant
    re-décide la notabilité, rien n'est perdu)."""
    # attach_capacity (D32) AVANT la persistance de la baseline : sans les
    # prévisions, new_capacity_alerts ne peut jamais être calculé par le
    # diff suivant, et la capacité n'entraîne jamais le rapport quotidien
    # (audit bloquant D29/D32).
    curr = digest.attach_capacity(
        digest.inject_hub(digest.build_report(data_dir)), data_dir)
    if not always:
        diff = digest.diff_reports(_read_last(data_dir), curr)
        if not _notable(diff):
            print("report_mail : rien de notable depuis le dernier rapport — silencieux")
            return 0

    text = actor.fr_report(data_dir)
    # Sujet = l'essentiel en une ligne (mêmes compteurs que la ligne 2 du
    # rapport) : le destinataire lit la situation sans ouvrir le mail.
    risks = actor.summarize(data_dir)
    n_total, n_ok = len(risks), sum(1 for r in risks.values() if r == "ok")
    n_todo = n_total - n_ok
    subject = (f"[vigicortex] {n_total} cibles — tout OK" if not n_todo
               else f"[vigicortex] {n_total} cibles — {n_ok} OK / {n_todo} à traiter")
    if dry_run:
        print("[dry-run] brouillon qui serait stagié :")
        print(text)
        return 0
    try:
        item_id = gate.stage(data_dir, kind="report", hosts=[], subject=subject,
                             message=text, critical=False, now=now)
    except OSError as e:
        print(f"[warn] report_mail : stage impossible : {e}", file=sys.stderr)
        return 1
    # Stage réussi : la baseline mail = le rapport courant (le prochain diff
    # se fait contre elle) — le MÊME rapport que celui stagié, écrit de façon
    # atomique (audit MOYEN-12).
    digest.atomic_write_json(os.path.join(data_dir, digest.MAIL_LAST_REPORT_REL),
                             curr)
    print(f"report_mail : brouillon stagié (item {item_id}) — en attente de revue agent")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Digest périodique par email (FR)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run", help="un tour : état des lieux stagié (passage agent)")
    p.add_argument("--data-dir", required=True)
    p.add_argument("--always", action="store_true",
                   help="envoie même sans changement notable (le timer dose)")
    p.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.data_dir):
        print(f"[error] data-dir introuvable : {args.data_dir}", file=sys.stderr)
        return 1
    return run(args.data_dir, always=args.always, dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
