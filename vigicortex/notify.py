"""Alert delivery: ntfy, SMTP e-mail, Matrix, signed webhook. Targets are operator
configuration only (environment); nothing client-provided is ever a URL."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage

from . import agent_alerts
from . import db as dbm
from . import findings as fnd

log = logging.getLogger("vigicortex.notify")
_PRIO = {"info": "2", "low": "2", "medium": "3", "high": "4", "critical": "5"}


def channels(settings) -> list[str]:
    out = []
    if settings.ntfy_url:
        out.append("ntfy")
    if settings.smtp_host and settings.smtp_to and settings.smtp_from:
        out.append("email")
    if (
        settings.matrix_url
        and settings.matrix_room
        and (
            settings.matrix_token or (settings.matrix_user and settings.matrix_password)
        )
    ):
        out.append("matrix")
    if settings.webhook_url:
        out.append("webhook")
    return out


def config_problems(settings) -> list[str]:
    """Half-configured channels: these are silently unused or fail, so `check` says why."""
    out = []
    if settings.ntfy_token and not settings.ntfy_url:
        out.append(
            "VC_NTFY_TOKEN is set but VC_NTFY_URL is empty: ntfy is OFF. Put the full topic URL in "
            "VC_NTFY_URL (e.g. https://ntfy.sh/<topic>); VC_NTFY_TOKEN is only for an account token"
        )
    if settings.ntfy_url:
        path = urllib.parse.urlsplit(settings.ntfy_url).path.strip("/")
        if not path:
            out.append("VC_NTFY_URL has no topic: it must be https://<server>/<topic>")
        if settings.ntfy_token and not settings.ntfy_token.startswith("tk_"):
            out.append(
                "VC_NTFY_TOKEN does not look like an ntfy access token (tk_...). For a public topic, "
                "leave it empty: a wrong token makes the server answer 401"
            )
    if settings.smtp_host and not settings.smtp_to:
        out.append("VC_SMTP_HOST is set but VC_SMTP_TO is empty: e-mail is OFF")
    return out


def _check_url(url: str) -> None:
    if not url.startswith("https://") and not url.startswith("http://127.0.0.1"):
        raise ValueError("notification URL must be https")


def _post(url: str, data: bytes, headers: dict, timeout: int = 15) -> None:
    _check_url(url)
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        r.read(1024)


def heartbeat(settings, timeout: int = 10) -> bool:
    """Dead man's switch: GET VC_HEARTBEAT_URL after every successful cycle (Healthchecks, Uptime
    Kuma "push" monitor, Gatus...). The hub cannot report its own death: the external service
    alerts you when the pings stop (hub down, VM off, scheduler stuck, network cut)."""
    if not settings.heartbeat_url:
        return False
    try:
        _check_url(settings.heartbeat_url)
        req = urllib.request.Request(
            settings.heartbeat_url, headers={"User-Agent": "vigicortex-hub"}
        )
        with urllib.request.urlopen(req, timeout=timeout) as r:
            r.read(1024)
        return True
    except Exception as e:  # noqa: BLE001 — never break the cycle; the missing ping is the alert
        log.warning("heartbeat to the external monitor failed: %s", explain_error(e))
        return False


def _json_request(
    method: str, url: str, body: dict | None, headers: dict, timeout: int = 15
) -> dict:
    _check_url(url)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", **headers},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read(65536) or b"{}")
    return out if isinstance(out, dict) else {}


NTFY_MAX_BYTES = 3900  # ntfy turns larger messages into attachments: keep the text readable in the app


def _header_text(s: str, limit: int = 200) -> str:
    """HTTP headers are latin-1: send UTF-8 titles (accents) as an RFC 2047 encoded-word, which ntfy decodes."""
    s = s[:limit]
    if s.isascii():
        return s
    import base64

    return "=?UTF-8?B?" + base64.b64encode(s.encode("utf-8")).decode("ascii") + "?="


def send_ntfy(settings, title: str, body: str, severity: str) -> None:
    h = {
        "Title": _header_text(title, 120),
        "Priority": _PRIO.get(severity, "3"),
        "Tags": "rotating_light" if severity in ("high", "critical") else "warning",
        "Markdown": "yes",
    }
    if settings.ntfy_token:
        h["Authorization"] = "Bearer " + settings.ntfy_token
    raw = body.encode("utf-8")
    if len(raw) > NTFY_MAX_BYTES:
        note = b"\n\n[truncated: full text by e-mail and in the portal]"
        raw = (
            raw[: NTFY_MAX_BYTES - len(note)].decode("utf-8", "ignore").encode("utf-8")
            + note
        )
    _post(settings.ntfy_url, raw, h)


def smtp_context(settings) -> ssl.SSLContext:
    """System CAs, or the CA of an internal mail server (VC_SMTP_CA_FILE). Verification can only be
    switched off explicitly (VC_SMTP_TLS_VERIFY=0), and `vigicortex-hub check` then warns."""
    ctx = ssl.create_default_context(cafile=settings.smtp_ca_file or None)
    if not settings.smtp_tls_verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


_HTTP_HINTS = {
    "ntfy": {
        401: "the server refused VC_NTFY_TOKEN. For a public topic on ntfy.sh, leave VC_NTFY_TOKEN empty: "
        "the topic is the end of VC_NTFY_URL. VC_NTFY_TOKEN is only for an ntfy account access token (tk_...)",
        403: "this topic is reserved or needs an account: pick another topic name, or set VC_NTFY_TOKEN "
        "to an access token (tk_...) that may publish to it",
        404: "VC_NTFY_URL must be the full topic URL, e.g. https://ntfy.sh/<topic>",
        429: "rate limited by the ntfy server (too many messages); it will be retried",
    },
    "webhook": {
        401: "the receiver refused the request (check VC_WEBHOOK_SECRET on both sides)",
        403: "the receiver refused the request (check VC_WEBHOOK_SECRET on both sides)",
    },
    "matrix": {
        401: "Matrix login refused (check VC_MATRIX_TOKEN or VC_MATRIX_USER / VC_MATRIX_PASSWORD)",
        403: "the Matrix account may not post in VC_MATRIX_ROOM (invite it to the room)",
    },
}


def explain_error(e: Exception, channel: str = "") -> str:
    """A short reason an operator can act on (never includes credentials)."""
    if isinstance(
        e, urllib.error.HTTPError
    ):  # the server answered: not a network problem
        hint = _HTTP_HINTS.get(channel, {}).get(e.code)
        return f"the server answered HTTP {e.code} {e.reason}" + (
            f": {hint}" if hint else ""
        )
    if isinstance(e, urllib.error.URLError) and not isinstance(e.reason, ssl.SSLError):
        return f"cannot reach the server ({e.reason})"
    if isinstance(e, ssl.SSLCertVerificationError):
        why = getattr(e, "verify_message", "") or str(e)
        return (
            f"server certificate not trusted ({why}). The mail server uses a self-signed or internal "
            "certificate, or VC_SMTP_HOST is not the name in its certificate. Fix: VC_SMTP_HOST = the name "
            "in the certificate, or VC_SMTP_CA_FILE = its CA (PEM); last resort VC_SMTP_TLS_VERIFY=0"
        )
    if isinstance(e, smtplib.SMTPAuthenticationError):
        return "login refused (check VC_SMTP_USER / VC_SMTP_PASSWORD)"
    if isinstance(e, smtplib.SMTPNotSupportedError):
        return (
            "the server does not offer STARTTLS on this port (port 465 = implicit TLS)"
        )
    if isinstance(
        e, (ConnectionRefusedError, TimeoutError, OSError)
    ) and not isinstance(e, ssl.SSLError):
        return f"cannot reach the server ({type(e).__name__}: {e})"
    return f"{type(e).__name__}: {e}"[:300]


def send_email(settings, subject: str, body: str, severity: str = "") -> None:
    to = list(settings.smtp_to)
    if (
        severity == "critical"
    ):  # extra recipients for critical alerts only (VC_SMTP_CRITICAL_TO)
        to += [a for a in settings.smtp_critical_to if a not in to]
    send_email_to(settings, to, subject, body)


def email_ready(settings) -> bool:
    return bool(settings.smtp_host and settings.smtp_from)


def send_email_to(settings, to: list, subject: str, body: str) -> None:
    if not email_ready(settings):
        raise RuntimeError(
            "e-mail is not configured on the hub (VC_SMTP_HOST, VC_SMTP_FROM)"
        )
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = (
        subject[:200],
        settings.smtp_from,
        ", ".join(to),
    )
    msg.set_content(body)
    ctx = smtp_context(settings)
    if settings.smtp_port == 465:  # implicit TLS ("SMTPS")
        server = smtplib.SMTP_SSL(
            settings.smtp_host, settings.smtp_port, timeout=20, context=ctx
        )
    else:
        server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20)
    with server as s:
        if settings.smtp_port != 465 and settings.smtp_starttls:
            s.starttls(context=ctx)
        if settings.smtp_user:
            s.login(settings.smtp_user, settings.smtp_password)
        s.send_message(msg)


_matrix_lock = threading.Lock()
_matrix_cache: dict = {}  # access token from a password login and resolved room id, per process


def send_matrix(settings, title: str, body: str, severity: str) -> None:
    """Matrix client-server API: an access token (VC_MATRIX_TOKEN, preferred) or a password login done
    once per process; VC_MATRIX_ROOM may be a room id (!x:server) or an alias (#x:server)."""
    base = settings.matrix_url.rstrip("/")
    api = base + "/_matrix/client/v3"
    with _matrix_lock:
        token = settings.matrix_token or _matrix_cache.get(
            ("token", base, settings.matrix_user)
        )
        if not token:
            r = _json_request(
                "POST",
                api + "/login",
                {
                    "type": "m.login.password",
                    "identifier": {"type": "m.id.user", "user": settings.matrix_user},
                    "password": settings.matrix_password,
                    "initial_device_display_name": "VigiCortex hub",
                },
                {},
            )
            token = r.get("access_token") or ""
            if not token:
                raise ValueError("matrix login refused")
            _matrix_cache[("token", base, settings.matrix_user)] = token
        room = settings.matrix_room
        if room.startswith("#"):
            rid = _matrix_cache.get(("room", base, room))
            if not rid:
                r = _json_request(
                    "GET",
                    api + "/directory/room/" + urllib.parse.quote(room, safe=""),
                    None,
                    {"Authorization": "Bearer " + token},
                )
                rid = r.get("room_id") or ""
                if not rid:
                    raise ValueError("matrix room alias not found")
                _matrix_cache[("room", base, room)] = rid
            room = rid
    txn = f"vc{int(time.time() * 1000)}{threading.get_ident() % 10000:04d}"
    text = f"[{severity.upper()}] {title}\n\n{body}"
    try:
        _json_request(
            "PUT",
            "{}/rooms/{}/send/m.room.message/{}".format(
                api, urllib.parse.quote(room, safe=""), txn
            ),
            {"msgtype": "m.text", "body": text[:8000]},
            {"Authorization": "Bearer " + token},
        )
    except urllib.error.HTTPError as e:
        if (
            e.code == 401 and not settings.matrix_token
        ):  # cached session expired: log in again next time
            with _matrix_lock:
                _matrix_cache.pop(("token", base, settings.matrix_user), None)
        raise


def send_webhook(settings, payload: dict) -> None:
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    h = {"Content-Type": "application/json"}
    if settings.webhook_secret:
        h["X-VigiCortex-Signature"] = (
            "sha256="
            + hmac.new(
                settings.webhook_secret.encode(), raw, hashlib.sha256
            ).hexdigest()
        )
    _post(settings.webhook_url, raw, h)


def deliver(
    settings,
    title: str,
    body: str,
    severity: str,
    payload: dict | None = None,
    errors: dict | None = None,
) -> list[str]:
    """Send on every configured channel. Returns the channels that succeeded; `errors` (optional)
    receives a readable reason per failed channel."""
    ok = []
    for ch in channels(settings):
        try:
            if ch == "ntfy":
                send_ntfy(settings, title, body, severity)
            elif ch == "email":
                send_email(settings, title, body, severity)
            elif ch == "matrix":
                send_matrix(settings, title, body, severity)
            else:
                send_webhook(
                    settings,
                    payload or {"title": title, "body": body, "severity": severity},
                )
            ok.append(ch)
        except Exception as e:  # noqa: BLE001 — one broken channel must not block the others
            reason = explain_error(e, ch)
            log.warning("notification via %s failed: %s", ch, reason)
            if errors is not None:
                errors[ch] = reason
    return ok


RETRY_AFTER = 300  # a failed delivery is retried at most every 5 minutes
_retry_at: dict = {}  # ("finding"|"agent", id) -> time before which we do not retry


def _may_try(key, now: float) -> bool:
    return _retry_at.get(key, 0) <= now


def _failed(key, now: float) -> None:
    _retry_at[key] = now + RETRY_AFTER


def dispatch_pending(settings, now: float | None = None) -> int:
    """Notify every open finding at/above the threshold not yet notified at its
    current severity. A finding is marked only after a channel accepted it, so
    failures are retried (every 5 minutes). In agent mode a finding is held for its
    grace period first, then sent raw if no agent message covered it."""
    if not channels(settings):
        return 0
    now = now if now is not None else time.time()
    with dbm.reader(settings.db_path) as c:
        pending = fnd.pending_notifications(c, settings.notify_min_severity)
    sent = 0
    for f in pending:
        if agent_alerts.held(settings, f, now) or not _may_try(
            ("finding", f["id"]), now
        ):
            continue
        host = f["host"] or "hub"
        link = (
            f"{settings.public_url}/findings/{f['id']}" if settings.public_url else ""
        )
        body = f"[{f['severity'].upper()}] {host}: {f['title']}\n{link}".strip()
        if settings.agent_alerts:
            body = (
                f"No analysis from the AI agent within "
                f"{agent_alerts.grace_seconds(settings, f['severity']) // 60} min; raw alert:\n\n"
                + body
            )
        ok = deliver(
            settings,
            f"VigiCortex {f['severity']}: {host}",
            body,
            f["severity"],
            {
                "id": f["id"],
                "host": host,
                "severity": f["severity"],
                "title": f["title"],
                "kind": f["kind"],
                "link": link,
                "raw": True,
            },
        )
        if ok:
            with dbm.session(settings.db_path) as c:
                fnd.mark_notified(c, f["id"], f["severity"])
            sent += 1
        else:
            _failed(("finding", f["id"]), now)
    return sent


_agent_dispatch = (
    threading.Lock()
)  # the API (POST /agent/notify) and the scheduler both dispatch


def dispatch_agent_messages(settings, now: float | None = None) -> int:
    """Deliver queued agent analyses (with the hub's facts block) on every channel.
    One dispatcher at a time: a second caller returns at once and the message, if still queued,
    leaves with the next scheduler tick (~20 s). Without this, a message read by both before the
    first delivery finished was sent twice."""
    if not channels(settings):
        return 0
    if not _agent_dispatch.acquire(blocking=False):
        return 0
    try:
        return _dispatch_agent_messages(settings, now)
    finally:
        _agent_dispatch.release()


def _dispatch_agent_messages(settings, now: float | None = None) -> int:
    now = now if now is not None else time.time()
    with dbm.reader(settings.db_path) as c:
        queue = c.execute(
            "SELECT * FROM agent_messages WHERE delivered_at IS NULL AND attempts<20 "
            "AND next_try<=? ORDER BY id",
            (now,),
        ).fetchall()
        prepared = [(m, *agent_alerts.format_message(c, settings, m)) for m in queue]
    sent = 0
    for m, title, body in prepared:
        ok = deliver(
            settings,
            title,
            body,
            m["severity"],
            {
                "title": title,
                "body": body,
                "severity": m["severity"],
                "agent_message": m["id"],
                "findings": [s["id"] for s in json.loads(m["findings"] or "[]")],
            },
        )
        with dbm.session(settings.db_path) as c:
            if ok:
                c.execute(
                    "UPDATE agent_messages SET delivered_at=?, channels=?, attempts=attempts+1 WHERE id=?",
                    (now, ",".join(ok), m["id"]),
                )
                agent_alerts.mark_covered(c, m)
                sent += 1
            else:
                c.execute(
                    "UPDATE agent_messages SET attempts=attempts+1, next_try=? WHERE id=?",
                    (now + RETRY_AFTER, m["id"]),
                )
    return sent
