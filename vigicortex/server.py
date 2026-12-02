"""Process entry: ingest listener, admin listener and scheduler in one process."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import threading

import uvicorn

from . import app_admin, app_ingest, db as dbm
from .config import Settings
from .scheduler import Scheduler

log = logging.getLogger("vigicortex")


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def check_transport(s: Settings) -> None:
    """S5: never serve credentials over plain HTTP on a non-loopback address."""
    for name, bind in (("ingest", s.ingest_bind), ("admin", s.admin_bind)):
        if not _is_loopback(bind) and not s.tls_cert and not s.allow_insecure_http:
            raise SystemExit(
                f"refusing to bind the {name} listener on {bind} without TLS. Set VC_TLS_CERT/VC_TLS_KEY, "
                "or bind to loopback behind a TLS reverse proxy (VC_ALLOW_INSECURE_HTTP=1 overrides, "
                "for tests only).")
    if bool(s.tls_cert) != bool(s.tls_key):
        raise SystemExit("VC_TLS_CERT and VC_TLS_KEY must be set together")


def _config(app, host: str, port: int, s: Settings) -> uvicorn.Config:
    return uvicorn.Config(app, host=host, port=port, ssl_certfile=s.tls_cert or None,
                          ssl_keyfile=s.tls_key or None, log_level="warning", access_log=False,
                          server_header=False, date_header=False, proxy_headers=False,
                          limit_concurrency=200, timeout_keep_alive=5, h11_max_incomplete_event_size=16384)


def serve(s: Settings) -> None:
    check_transport(s)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    dbm.init(s.db_path)
    ingest_srv = uvicorn.Server(_config(app_ingest.create_app(s), s.ingest_bind, s.ingest_port, s))
    ingest_srv.install_signal_handlers = lambda: None   # the admin server owns SIGTERM/SIGINT
    admin_srv = uvicorn.Server(_config(app_admin.create_app(s), s.admin_bind, s.admin_port, s))
    t = threading.Thread(target=lambda: asyncio.run(ingest_srv.serve()), daemon=True, name="ingest")
    t.start()
    sched = Scheduler(s)
    sched.start()
    log.info("VigiCortex up: ingest %s:%s, admin %s:%s", s.ingest_bind, s.ingest_port, s.admin_bind, s.admin_port)
    try:
        admin_srv.run()
    finally:
        sched.stop_flag.set()
        ingest_srv.should_exit = True
        t.join(timeout=10)
