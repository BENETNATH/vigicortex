"""Tests du canal mail (hub/alert/mail.py).

Couvre : MOYEN-13b du lot 2 — la déconnexion (QUIT) d'un serveur SMTP qui
s'est déjà déconnecté (ou a cassé la connexion après l'acceptation 250) ne
doit PAS faire échouer l'envoi : le message EST parti, et l'appelant
(notificateur) ne doit pas le mettre en retry sur un état fantôme.
"""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import smtplib  # noqa: E402
import mail     # noqa: E402


class _FakeSMTP:
    """Serveur SMTP factice : enregistre les appels ; quit() peut lever."""

    def __init__(self, host, port, timeout=None, quit_raises=False):
        self.quit_raises = quit_raises
        mail._last_smtp = self

    def starttls(self):
        return None

    def login(self, user, password):
        pass

    def send_message(self, msg):
        return None

    def quit(self):
        if self.quit_raises:
            raise ConnectionError("SMTP: le serveur a déjà coupé (désync post-250)")


def test_send_success(monkeypatch):
    """Cas nominal : la connexion est fermée (QUIT envoyé) et l'envoi
    renvoie les destinataires."""
    monkeypatch.setenv("EMAIL_SMTP_HOST", "smtp.local")
    monkeypatch.setenv("EMAIL_SMTP_PORT", "587")
    monkeypatch.setenv("EMAIL_ADDRESS", "from@lab")
    monkeypatch.setenv("VIGICORTEX_ALERT_TO", "a@lab,b@lab")
    monkeypatch.setattr(smtplib, "SMTP", lambda host, port=None, timeout=None:
                        _FakeSMTP(host, port, timeout))
    to = mail.send("sujet", "corps")
    assert to == ["a@lab", "b@lab"]
    assert mail._last_smtp is not None


def test_send_quit_failure_does_not_fail_send(monkeypatch):
    """MOYEN-13b : le QUIT lève (connexion déjà morte côté serveur —
    comportement observé sur certains SMTP après acceptation) : l'envoi est
    RÉUSSI, send() renvoie les destinataires sans exception (l'appelant ne
    doit pas relancer un message qui est parti)."""
    monkeypatch.setenv("EMAIL_SMTP_HOST", "smtp.local")
    monkeypatch.setenv("EMAIL_SMTP_PORT", "587")
    monkeypatch.setenv("EMAIL_ADDRESS", "from@lab")
    monkeypatch.setenv("VIGICORTEX_ALERT_TO", "a@lab")
    monkeypatch.setattr(smtplib, "SMTP", lambda host, port=None, timeout=None:
                        _FakeSMTP(host, port, timeout, quit_raises=True))
    to = mail.send("sujet", "corps")
    assert to == ["a@lab"]


def test_send_real_failure_still_raises(monkeypatch):
    """Contrôle : un échec VRAI de l'envoi (send_message) lève toujours —
    la tolérance porte sur la déconnexion seule, pas sur l'acceptation."""
    class _Broken(_FakeSMTP):
        def send_message(self, msg):
            raise ConnectionError("refus de la boîte")
    monkeypatch.setenv("EMAIL_SMTP_HOST", "smtp.local")
    monkeypatch.setenv("EMAIL_SMTP_PORT", "587")
    monkeypatch.setenv("EMAIL_ADDRESS", "from@lab")
    monkeypatch.setenv("VIGICORTEX_ALERT_TO", "a@lab")
    monkeypatch.setattr(smtplib, "SMTP", lambda host, port=None, timeout=None:
                        _Broken(host, port, timeout, quit_raises=True))
    import pytest
    with pytest.raises(Exception):
        mail.send("sujet", "corps")
