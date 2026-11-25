#!/usr/bin/env python3
"""VigiCortex — canal d'alerte par email (SMTP), partagé.

Un SEUL endroit pour l'envoi d'alertes par mail, réutilisé par les
notificateurs : CVE (notify.py), disque (disk_alert.py), digest périodique
(report_mail.py). Pure stdlib — s'exécute partout avec python3.

Le hub réutilise l'INFRA SMTP de l'opérateur : mêmes balises EMAIL_* que
l'env opérateur (synchronisées dans alert.env par le deploy). Pas de
duplication de configuration SMTP.

Variables d'env (EnvironmentFile de l'unité — jamais dans les logs) :
  EMAIL_SMTP_HOST, EMAIL_SMTP_PORT, EMAIL_ADDRESS, EMAIL_PASSWORD
  (EMAIL_ADDRESS = expéditeur ET login SMTP)
  VIGICORTEX_ALERT_TO   (To, virgule-séparé)
  [VIGICORTEX_CRITICAL_TO]  destinataires SUPPLÉMENTAIRES pour les critiques

Design : best-effort. ``send()`` lève une exception si la boîte aux lettres
refuse ; l'appelant décide (pending/retry). Un serveur SMTP down ne doit
JAMAIS bloquer un job — c'est le contrat que les notificateurs respectent.
"""
from __future__ import annotations

import os
import smtplib
from email.message import EmailMessage

# Noms de variables — MÊMES noms que l'env opérateur (balises email de l'opérateur).
HOST = "EMAIL_SMTP_HOST"
PORT = "EMAIL_SMTP_PORT"
USER = "EMAIL_ADDRESS"
PASS = "EMAIL_PASSWORD"
FROM = "EMAIL_ADDRESS"
TO = "VIGICORTEX_ALERT_TO"
TO_CRIT = "VIGICORTEX_CRITICAL_TO"

_TIMEOUT_S = 15


def configured() -> bool:
    """True si le minimum est présent : serveur, expéditeur, ≥1 destinataire."""
    return bool(os.environ.get(HOST) and os.environ.get(FROM) and os.environ.get(TO))


def recipients(level: str = "warn") -> list[str]:
    """Destinataires dédupliqués, ordre stable : VIGICORTEX_ALERT_TO, plus
    VIGICORTEX_CRITICAL_TO quand le niveau est critique (escalade)."""
    to = [a.strip() for a in os.environ.get(TO, "").split(",") if a.strip()]
    if level in ("critical", "crit"):
        to += [a.strip() for a in os.environ.get(TO_CRIT, "").split(",") if a.strip()]
    out: list[str] = []
    for a in to:
        if a not in out:
            out.append(a)
    return out


def port_int() -> int:
    try:
        return int(os.environ.get(PORT, "587") or "587")
    except ValueError:
        return 587


def send(subject: str, body: str, level: str = "warn",
         to: list[str] | None = None) -> list[str]:
    """Envoie l'email ; renvoie les destinataires réellement visés.

    Lève ``RuntimeError`` si SMTP est non configuré ou sans destinataire ;
    lève (``smttplib``/``OSError``) si l'envoi échoue — l'appelant gère le
    retry. Ne renvoie QUE si la boîte aux lettres a accepté le message.
    """
    host = os.environ.get(HOST, "")
    from_addr = os.environ.get(FROM, "")
    if not (host and from_addr):
        raise RuntimeError("SMTP non configuré (EMAIL_SMTP_HOST/EMAIL_ADDRESS)")
    to = to or recipients(level)
    if not to:
        raise RuntimeError("SMTP sans destinataire (VIGICORTEX_ALERT_TO vide)")

    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg.set_content(body)

    port = port_int()
    if port == 465:
        server = smtplib.SMTP_SSL(host, port, timeout=_TIMEOUT_S)
    else:
        server = smtplib.SMTP(host, port, timeout=_TIMEOUT_S)
    try:
        user = os.environ.get(USER, "")
        if user:
            if port != 465:
                server.starttls()
            server.login(user, os.environ.get(PASS, ""))
        elif port != 465:
            server.starttls()
        server.send_message(msg)
    finally:
        # Audit MOYEN-13b : le QUIT peut lever si le serveur a déjà coupé la
        # connexion (désync post-acceptation, observé sur certains SMTP) —
        # le message EST parti : l'échec de déconnexion ne fait pas échouer
        # l'envoi (l'appelant ne relance pas un message livré).
        try:
            server.quit()
        except Exception:  # noqa: BLE001 — la déconnexion est best-effort
            pass
    return to


def main(argv=None) -> int:
    """Self-test minimal : ``mail.py check`` vérifie la config sans envoyer.

    Utile en smoke après déploiement : affiche ce qui est prêt/à compléter.
    """
    import sys
    cmd = argv[1] if argv and len(argv) > 1 else "check"
    if cmd == "check":
        def _v(name, default):
            return os.environ.get(name) or default
        print("EMAIL_SMTP_HOST        : " + _v(HOST, "à compléter"))
        print("EMAIL_SMTP_PORT        : " + str(port_int()))
        print("EMAIL_ADDRESS          : " + _v(FROM, "à compléter"))
        print("EMAIL_PASSWORD         : " + ("défini" if os.environ.get(PASS) else "absent"))
        print("VIGICORTEX_ALERT_TO    : " + _v(TO, "à compléter"))
        print("VIGICORTEX_CRITICAL_TO : " + _v(TO_CRIT, "optionnel"))
        print("configurée" if configured() else "NON configurée (email en pending)")
        return 0
    print("usage: mail.py check", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
