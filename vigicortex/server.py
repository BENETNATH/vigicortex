"""Process entry: ingest listener, admin listener and scheduler in one process."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import threading

import uvicorn

from . import app_admin, app_ingest
from . import db as dbm
from .config import Settings
from .scheduler import Scheduler

log = logging.getLogger("vigicortex")


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def admin_tls(s: Settings) -> bool:
    return bool(s.tls_cert) and s.admin_tls


def _wide(cidr: str) -> bool:
    try:
        return ipaddress.ip_network(cidr, strict=False).prefixlen == 0
    except ValueError:
        return True


def check_transport(s: Settings) -> None:
    """S5: never serve credentials over plain HTTP on a non-loopback address.
    One exception, for a TLS reverse proxy that talks HTTP to the hub (VC_ADMIN_TLS=0): the admin
    listener then answers only the addresses of VC_ADMIN_ALLOW_CIDRS (the proxy, loopback)."""
    if bool(s.tls_cert) != bool(s.tls_key):
        raise SystemExit("VC_TLS_CERT and VC_TLS_KEY must be set together")
    for name, bind, tls in (
        ("ingest", s.ingest_bind, bool(s.tls_cert)),
        ("admin", s.admin_bind, admin_tls(s)),
    ):
        if _is_loopback(bind) or tls or s.allow_insecure_http:
            continue
        if (
            name == "admin"
            and not s.admin_tls
            and s.admin_allow_cidrs
            and not any(_wide(c) for c in s.admin_allow_cidrs)
        ):
            continue
        if name == "admin" and not s.admin_tls:
            raise SystemExit(
                "VC_ADMIN_TLS=0 on a network address needs VC_ADMIN_ALLOW_CIDRS: the reverse proxy's "
                "address (and 127.0.0.1/32), so that nobody else can talk plain HTTP to the portal"
            )
        raise SystemExit(
            f"refusing to bind the {name} listener on {bind} without TLS. Set VC_TLS_CERT/VC_TLS_KEY, "
            "or bind to loopback behind a TLS reverse proxy (VC_ALLOW_INSECURE_HTTP=1 overrides, "
            "for tests only)."
        )
    for name, port in (("ingest", s.ingest_port), ("admin", s.admin_port)):
        if port < 1024 and os.geteuid() != 0 and not _can_bind_low_ports():
            raise SystemExit(
                f"VC_{name.upper()}_PORT={port} is below 1024: the service needs the right to use it. "
                "Run `sudo vigicortex-update --force` (or deploy/install-hub.sh): it grants exactly that "
                "(CAP_NET_BIND_SERVICE) when a port below 1024 is configured."
            )


def portal_exposure(s: Settings) -> list[str]:
    """Portal reachable from the monitored machines' networks: a compromised client could then
    try passwords on it (and read them, in plain HTTP)."""
    out = []
    if _is_loopback(s.admin_bind) or not s.admin_allow_cidrs:
        return out
    try:
        admin = [ipaddress.ip_network(c, strict=False) for c in s.admin_allow_cidrs]
        clients = [ipaddress.ip_network(c, strict=False) for c in s.ingest_allow_cidrs]
    except ValueError:
        return out
    for a in admin:
        if a.prefixlen == a.max_prefixlen or a.is_loopback:
            continue
        for c in clients:
            if a.version == c.version and a.overlaps(c):
                out.append(
                    f"VC_ADMIN_ALLOW_CIDRS {a} overlaps the clients' network {c}: monitored machines "
                    "can reach the portal"
                    + (" in plain HTTP" if not admin_tls(s) else "")
                    + ". List only the proxy and your own workstation / VPN networks."
                )
                break
    return out


def _can_bind_low_ports() -> bool:
    try:
        with open("/proc/self/status", encoding="ascii") as f:
            for line in f:
                if line.startswith("CapEff:"):
                    return bool(
                        int(line.split()[1], 16) & (1 << 10)
                    )  # CAP_NET_BIND_SERVICE
    except (OSError, ValueError):
        pass
    return False


def _config(app, host: str, port: int, s: Settings, tls: bool = True) -> uvicorn.Config:
    return uvicorn.Config(
        app,
        host=host,
        port=port,
        ssl_certfile=(s.tls_cert or None) if tls else None,
        ssl_keyfile=(s.tls_key or None) if tls else None,
        log_level="warning",
        access_log=False,
        server_header=False,
        date_header=False,
        proxy_headers=False,
        limit_concurrency=200,
        timeout_keep_alive=5,
        h11_max_incomplete_event_size=16384,
    )


def serve(s: Settings) -> None:
    check_transport(s)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s"
    )
    dbm.init(s.db_path)
    ingest_srv = uvicorn.Server(
        _config(app_ingest.create_app(s), s.ingest_bind, s.ingest_port, s)
    )
    admin_srv = uvicorn.Server(
        _config(app_admin.create_app(s), s.admin_bind, s.admin_port, s, admin_tls(s))
    )
    t = threading.Thread(
        target=lambda: asyncio.run(ingest_srv.serve()), daemon=True, name="ingest"
    )
    t.start()
    sched = Scheduler(s)
    sched.start()
    log.info(
        "VigiCortex up: ingest %s:%s, admin %s:%s",
        s.ingest_bind,
        s.ingest_port,
        s.admin_bind,
        s.admin_port,
    )
    try:
        admin_srv.run()
    finally:
        sched.stop_flag.set()
        ingest_srv.should_exit = True
        t.join(timeout=10)
