"""Alert delivery: ntfy, SMTP e-mail, signed webhook. Targets are operator
configuration only (environment); nothing client-provided is ever a URL."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import smtplib
import ssl
import urllib.request
from email.message import EmailMessage

from . import db as dbm, findings as fnd

log = logging.getLogger("vigicortex.notify")
_PRIO = {"info": "2", "low": "2", "medium": "3", "high": "4", "critical": "5"}


def channels(settings) -> list[str]:
    out = []
    if settings.ntfy_url:
        out.append("ntfy")
    if settings.smtp_host and settings.smtp_to and settings.smtp_from:
        out.append("email")
    if settings.webhook_url:
        out.append("webhook")
    return out


def _post(url: str, data: bytes, headers: dict, timeout: int = 15) -> None:
    if not url.startswith("https://") and not url.startswith("http://127.0.0.1"):
        raise ValueError("notification URL must be https")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        r.read(1024)


def _ascii(s: str) -> str:
    return s.encode("ascii", "replace").decode("ascii")


def send_ntfy(settings, title: str, body: str, severity: str) -> None:
    h = {"Title": _ascii(title)[:120], "Priority": _PRIO.get(severity, "3"),
         "Tags": "rotating_light" if severity in ("high", "critical") else "warning"}
    if settings.ntfy_token:
        h["Authorization"] = "Bearer " + settings.ntfy_token
    _post(settings.ntfy_url, body.encode("utf-8"), h)


def send_email(settings, subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject[:200], settings.smtp_from, ", ".join(settings.smtp_to)
    msg.set_content(body)
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as s:
        if settings.smtp_starttls:
            s.starttls(context=ssl.create_default_context())
        if settings.smtp_user:
            s.login(settings.smtp_user, settings.smtp_password)
        s.send_message(msg)


def send_webhook(settings, payload: dict) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    h = {"Content-Type": "application/json"}
    if settings.webhook_secret:
        h["X-VigiCortex-Signature"] = "sha256=" + hmac.new(
            settings.webhook_secret.encode(), raw, hashlib.sha256).hexdigest()
    _post(settings.webhook_url, raw, h)


def deliver(settings, title: str, body: str, severity: str, payload: dict | None = None) -> list[str]:
    """Send on every configured channel. Returns the channels that succeeded."""
    ok = []
    for ch in channels(settings):
        try:
            if ch == "ntfy":
                send_ntfy(settings, title, body, severity)
            elif ch == "email":
                send_email(settings, title, body)
            else:
                send_webhook(settings, payload or {"title": title, "body": body, "severity": severity})
            ok.append(ch)
        except Exception as e:  # noqa: BLE001 — one broken channel must not block the others
            log.warning("notification via %s failed: %s", ch, type(e).__name__)
    return ok


def dispatch_pending(settings) -> int:
    """Notify every open finding at/above the threshold not yet notified at its
    current severity. A finding is marked only after a channel accepted it, so
    failures are retried on the next cycle."""
    if not channels(settings):
        return 0
    with dbm.reader(settings.db_path) as c:
        pending = fnd.pending_notifications(c, settings.notify_min_severity)
    sent = 0
    for f in pending:
        host = f["host"] or "hub"
        link = f"{settings.public_url}/findings/{f['id']}" if settings.public_url else ""
        body = f"[{f['severity'].upper()}] {host}: {f['title']}\n{link}".strip()
        ok = deliver(settings, f"VigiCortex {f['severity']}: {host}", body, f["severity"],
                     {"id": f["id"], "host": host, "severity": f["severity"], "title": f["title"],
                      "kind": f["kind"], "link": link})
        if ok:
            with dbm.session(settings.db_path) as c:
                fnd.mark_notified(c, f["id"], f["severity"])
            sent += 1
    return sent
