"""Configuration: environment variables only (prefix VC_).

Nothing site-specific lives in the repository: hostnames, URLs, mail and push
settings, retention and network policy all come from the environment.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

_SEEN: set[str] = (
    set()
)  # every VC_* name the hub reads (to spot typos and foreign settings)
# read by other tools (agent, vc-deploy, vcctl, tests), never by the hub itself
_OTHER_TOOLS = {
    "ENV_FILE",
    "CA",
    "URL",
    "TOKEN",
    "ADMIN_URL",
    "ADMIN_TOKEN",
    "DEPLOY_ENV",
    "ENROLL_CODE",
    "CA_PEM",
    "AGENT_ETC",
    "AGENT_STATE",
    "TLS_TEST",
    "CLEANUP_ROOT",
    "TEST_ETC",
}


def _env(name: str, default: str = "") -> str:
    _SEEN.add(name)
    return os.environ.get(f"VC_{name}", default).strip()


def unknown_vars() -> list[tuple[str, str]]:
    """VC_* variables in the environment that the hub does not use: (name, hint).
    Call after load(). A misspelt or foreign setting is otherwise silently ignored."""
    import difflib

    known = sorted(_SEEN)
    out = []
    for k in sorted(os.environ):
        if not k.startswith("VC_") or k[3:] in _SEEN or k[3:] in _OTHER_TOOLS:
            continue
        name = k[3:]
        if "SMTP" in name and ("TLS" in name or "SSL" in name):
            hint = (
                "not needed: e-mail always uses TLS, STARTTLS by default (VC_SMTP_STARTTLS=1, port 587) "
                "or implicit TLS when VC_SMTP_PORT=465"
            )
        else:
            close = difflib.get_close_matches(name, known, n=1, cutoff=0.6)
            hint = (
                f"did you mean VC_{close[0]}?"
                if close
                else "not a VigiCortex hub setting"
            )
        out.append((k, hint))
    return out


def _int(name: str, default: int) -> int:
    raw = _env(name)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as e:
        raise SystemExit(f"VC_{name} must be an integer, got {raw!r}") from e


def _csv(name: str, default: str = "") -> tuple[str, ...]:
    return tuple(x.strip() for x in _env(name, default).split(",") if x.strip())


SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    ingest_bind: str
    ingest_port: int
    admin_bind: str
    admin_port: int
    public_url: str
    tls_cert: str
    tls_key: str
    allow_insecure_http: bool
    trusted_proxies: tuple[str, ...]
    ingest_allow_cidrs: tuple[str, ...]
    operator_user: str
    operator_password_hash: str
    debian_suites: tuple[str, ...]
    ubuntu_codenames: tuple[str, ...]
    feeds_enabled: bool
    feed_debian_url: str
    feed_oval_base: str
    ca_file: str
    stale_after_min: int
    retention_log_days: int
    retention_metrics_days: int
    retention_findings_days: int
    retention_digest_days: int
    retention_revoked_days: int
    backup_keep: int
    notify_min_severity: str
    ntfy_url: str
    ntfy_token: str
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    smtp_from: str
    smtp_to: tuple[str, ...]
    smtp_starttls: bool
    webhook_url: str
    webhook_secret: str
    digest_hour_utc: int
    cycle_seconds: int
    feed_refresh_hours: int = 6
    smtp_critical_to: tuple[str, ...] = ()
    matrix_url: str = ""
    matrix_token: str = ""
    matrix_user: str = ""
    matrix_password: str = ""
    matrix_room: str = ""
    admin_allow_cidrs: tuple[str, ...] = ()
    smtp_ca_file: str = ""
    smtp_tls_verify: bool = True
    agent_alerts: bool = False
    agent_grace_min: int = 15
    agent_grace_critical_min: int = 5
    agent_max_messages_per_hour: int = 30
    ingest_url: str = ""
    require_2fa: bool = False
    admin_tls: bool = True
    log_rules_off: tuple = ()
    eol_dates: dict = field(default_factory=dict)
    dist_dir: Path = Path("/opt/vigicortex-hub/dist")
    max_body_bytes: int = 4 * 1024 * 1024
    extra: dict = field(default_factory=dict)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "vigicortex.db"

    @property
    def operator_file(self) -> Path:
        return self.data_dir / "operator.json"

    @property
    def backup_dir(self) -> Path:
        return self.data_dir / "backups"


def _eol_dates(raw: str) -> dict:
    """VC_EOL_DATES=bullseye=2029-06-30,jammy=2032-05-31 (e.g. with paid extended support)."""
    import re as _re

    out = {}
    for part in raw.split(","):
        k, _, v = part.strip().partition("=")
        if _re.fullmatch(r"[a-z]{3,20}", k.strip()) and _re.fullmatch(
            r"\d{4}-\d{2}-\d{2}", v.strip()
        ):
            out[k.strip()] = v.strip()
    return out


def load() -> Settings:
    sev = _env("NOTIFY_MIN_SEVERITY", "high")
    if sev not in SEVERITIES:
        raise SystemExit(f"VC_NOTIFY_MIN_SEVERITY must be one of {SEVERITIES}")
    return Settings(
        data_dir=Path(_env("DATA_DIR", "/var/lib/vigicortex")),
        ingest_bind=_env("INGEST_BIND", "127.0.0.1"),
        ingest_port=_int("INGEST_PORT", 8780),
        admin_bind=_env("ADMIN_BIND", "127.0.0.1"),
        admin_port=_int("ADMIN_PORT", 8781),
        public_url=_env("PUBLIC_URL").rstrip("/"),
        tls_cert=_env("TLS_CERT"),
        tls_key=_env("TLS_KEY"),
        allow_insecure_http=_env("ALLOW_INSECURE_HTTP") == "1",
        trusted_proxies=_csv("TRUSTED_PROXIES"),
        ingest_allow_cidrs=_csv("INGEST_ALLOW_CIDRS"),
        operator_user=_env("OPERATOR_USER", "admin"),
        operator_password_hash=_env("OPERATOR_PASSWORD_HASH"),
        debian_suites=_csv("DEBIAN_SUITES", "bullseye,bookworm,trixie"),
        ubuntu_codenames=_csv("UBUNTU_CODENAMES", "focal,jammy,noble"),
        feeds_enabled=_env("DISABLE_FEEDS") != "1",
        feed_debian_url=_env(
            "FEED_DEBIAN_URL", "https://security-tracker.debian.org/tracker/data/json"
        ),
        feed_oval_base=_env(
            "FEED_OVAL_BASE", "https://security-metadata.canonical.com/oval"
        ),
        ca_file=_env("CA_FILE"),
        stale_after_min=_int("STALE_AFTER_MIN", 45),
        retention_log_days=_int("RETENTION_LOG_DAYS", 14),
        retention_metrics_days=_int("RETENTION_METRICS_DAYS", 14),
        retention_findings_days=_int("RETENTION_FINDINGS_DAYS", 90),
        retention_digest_days=_int("RETENTION_DIGEST_DAYS", 180),
        retention_revoked_days=_int("RETENTION_REVOKED_DAYS", 30),
        backup_keep=_int("BACKUP_KEEP", 7),
        notify_min_severity=sev,
        ntfy_url=_env("NTFY_URL"),
        ntfy_token=_env("NTFY_TOKEN"),
        smtp_host=_env("SMTP_HOST"),
        smtp_port=_int("SMTP_PORT", 587),
        smtp_user=_env("SMTP_USER"),
        smtp_password=_env("SMTP_PASSWORD"),
        smtp_from=_env("SMTP_FROM") or _env("SMTP_USER"),
        smtp_to=_csv("SMTP_TO"),
        smtp_starttls=_env("SMTP_STARTTLS", "1") != "0",
        webhook_url=_env("WEBHOOK_URL"),
        webhook_secret=_env("WEBHOOK_SECRET"),
        digest_hour_utc=_int("DIGEST_HOUR_UTC", 6),
        cycle_seconds=_int("CYCLE_SECONDS", 900),
        feed_refresh_hours=max(1, min(168, _int("FEED_REFRESH_HOURS", 6))),
        smtp_critical_to=_csv("SMTP_CRITICAL_TO"),
        matrix_url=_env("MATRIX_URL"),
        matrix_token=_env("MATRIX_TOKEN"),
        matrix_user=_env("MATRIX_USER"),
        matrix_password=_env("MATRIX_PASSWORD"),
        matrix_room=_env("MATRIX_ROOM"),
        admin_allow_cidrs=_csv("ADMIN_ALLOW_CIDRS"),
        smtp_ca_file=_env("SMTP_CA_FILE"),
        smtp_tls_verify=_env("SMTP_TLS_VERIFY", "1").lower()
        not in ("0", "false", "no", "off"),
        agent_alerts=_env("AGENT_ALERTS", "0").lower() in ("1", "true", "yes", "on"),
        agent_grace_min=max(1, min(240, _int("AGENT_GRACE_MIN", 15))),
        agent_grace_critical_min=max(1, min(240, _int("AGENT_GRACE_CRITICAL_MIN", 5))),
        agent_max_messages_per_hour=max(
            1, min(1000, _int("AGENT_MAX_MESSAGES_PER_HOUR", 30))
        ),
        ingest_url=_env("INGEST_URL").rstrip("/"),
        require_2fa=_env("REQUIRE_2FA", "0").lower() in ("1", "true", "yes", "on"),
        admin_tls=_env("ADMIN_TLS", "1").lower() not in ("0", "false", "no", "off"),
        log_rules_off=tuple(
            x.strip() for x in _env("LOG_RULES_OFF").split(",") if x.strip()
        ),
        eol_dates=_eol_dates(_env("EOL_DATES")),
        dist_dir=Path(_env("DIST_DIR", "/opt/vigicortex-hub/dist")),
    )
