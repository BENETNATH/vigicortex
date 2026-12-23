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
    """Never serve credentials over plain HTTP on a non-loopback address.
    One exception, for a TLS reverse proxy that talks HTTP to the hub (VC_ADMIN_TLS=0): the admin
    listener then accepts direct connections only from loopback and VC_TRUSTED_PROXIES (or, in
    older configurations without it, from a narrow VC_ADMIN_ALLOW_CIDRS): see web_common.admin_access."""
    if bool(s.tls_cert) != bool(s.tls_key):
        raise SystemExit("VC_TLS_CERT and VC_TLS_KEY must be set together")
    for name, bind, tls in (
        ("ingest", s.ingest_bind, bool(s.tls_cert)),
        ("admin", s.admin_bind, admin_tls(s)),
    ):
        if _is_loopback(bind) or tls or s.allow_insecure_http:
            continue
        if name == "admin" and not s.admin_tls:
            # plain HTTP behind a TLS proxy: the hub then accepts direct connections only from
            # loopback and the declared proxies (or, without VC_TRUSTED_PROXIES, from a narrow allow list)
            if s.trusted_proxies and not any(_wide(c) for c in s.trusted_proxies):
                continue
            if s.admin_allow_cidrs and not any(_wide(c) for c in s.admin_allow_cidrs):
                continue
            raise SystemExit(
                "VC_ADMIN_TLS=0 on a network address needs VC_TRUSTED_PROXIES=<the reverse proxy's address> "
                "(or a narrow VC_ADMIN_ALLOW_CIDRS): only that proxy and loopback may then talk plain HTTP "
                "to the portal"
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
    """Configurations where the portal is reachable more widely than intended: from the monitored
    machines (a compromised client could then try passwords on it), or in plain HTTP."""
    out = []
    if _is_loopback(s.admin_bind):
        return out
    plain = not s.admin_tls
    if not s.admin_allow_cidrs:
        if not (plain and s.trusted_proxies):
            out.append(
                f"VC_ADMIN_ALLOW_CIDRS is empty: every address that reaches port {s.admin_port} can open the portal, "
                "monitored machines included. List your workstation / VPN networks (and 127.0.0.1/32)."
            )
        return out
    try:
        admin = [ipaddress.ip_network(c, strict=False) for c in s.admin_allow_cidrs]
        clients = [ipaddress.ip_network(c, strict=False) for c in s.ingest_allow_cidrs]
    except ValueError:
        return out
    wide = [a for a in admin if a.prefixlen < a.max_prefixlen and not a.is_loopback]
    if plain and not s.trusted_proxies and wide:
        out.append(
            f"VC_ADMIN_TLS=0 without VC_TRUSTED_PROXIES: every machine of {wide[0]} can reach the portal "
            "in plain HTTP (passwords in clear). Set VC_TRUSTED_PROXIES=<proxy address>: only the proxy "
            "may then connect, and VC_ADMIN_ALLOW_CIDRS filters the real users behind it."
        )
    if wide and not clients:
        out.append(
            "VC_INGEST_ALLOW_CIDRS is empty, so the hub cannot tell whether VC_ADMIN_ALLOW_CIDRS "
            f"({wide[0]}) includes the monitored machines. Set VC_INGEST_ALLOW_CIDRS to the clients' networks."
        )
    proxy_nets = [
        ipaddress.ip_network(p, strict=False) for p in s.trusted_proxies if _valid(p)
    ]

    def is_proxy(a) -> bool:  # an allow entry that only covers declared proxies
        return any(a.version == p.version and a.subnet_of(p) for p in proxy_nets)

    for a in wide:
        if is_proxy(a):  # the proxies themselves: they reach the portal by design
            continue
        for c in clients:
            if a.version == c.version and a.overlaps(c):
                out.append(
                    f"VC_ADMIN_ALLOW_CIDRS {a} overlaps the clients' network {c}: monitored machines "
                    "can reach the portal"
                    + (" in plain HTTP" if plain and not s.trusted_proxies else "")
                    + ". List only the proxy and your own workstation / VPN networks."
                )
                break
    for a in admin:
        if not is_proxy(a):
            continue
        if a.prefixlen == a.max_prefixlen:
            out.append(
                f"VC_ADMIN_ALLOW_CIDRS lists the proxy {a.network_address} itself: whoever the proxy lets "
                "through may open the portal (the proxy's ACL decides). To have the hub filter users "
                "too, list their networks instead."
            )
        else:
            out.append(
                f"VC_ADMIN_ALLOW_CIDRS lists the proxies {a} themselves: needed only if they send no "
                "X-Forwarded-For (then their ACL decides who opens the portal; the hub logs a warning). "
                "If they do send it, remove this entry: the hub then filters the users' networks."
            )
        break
    return out


def _valid(cidr: str) -> bool:
    try:
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def _can_bind_low_ports() -> bool:
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("CapEff:"):
                    return bool(
                        int(line.split()[1], 16) & (1 << 10)
                    )  # CAP_NET_BIND_SERVICE
    except (OSError, ValueError):
        pass
    return False


def return_large_blocks_to_the_system() -> bool:
    """glibc keeps a freed 32 MB scrypt buffer in the arena of the thread that used it (its mmap
    threshold grows to that size after the first free). With one arena per worker thread, the hub's
    memory then grows by 32 MB for every thread that ever checked a password, up to its MemoryMax,
    and the kernel kills it. A fixed threshold makes such blocks plain mmaps, given back on free."""
    try:
        import ctypes

        libc = ctypes.CDLL("libc.so.6")
        return (
            libc.mallopt(-3, 1 << 20) == 1
        )  # M_MMAP_THRESHOLD = 1 MiB (also stops the growth)
    except (OSError, AttributeError):
        return False  # not glibc: nothing to do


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
    return_large_blocks_to_the_system()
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
    stopping = threading.Event()

    def run_ingest() -> None:
        try:
            asyncio.run(ingest_srv.serve())
        except BaseException:
            log.exception("ingest listener failed")
        if not stopping.is_set():
            # without this, the portal keeps answering, systemd shows "active" and no client can
            # report: stop the whole process so that systemd restarts it and the failure is visible
            log.critical(
                "ingest listener on %s:%s stopped: exiting so that systemd restarts the hub",
                s.ingest_bind,
                s.ingest_port,
            )
            logging.shutdown()
            os._exit(1)

    t = threading.Thread(target=run_ingest, daemon=True, name="ingest")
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
        stopping.set()
        sched.stop_flag.set()
        ingest_srv.should_exit = True
        t.join(timeout=10)
