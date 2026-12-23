"""Client-facing listener: enrollment and report ingestion ONLY.

It exposes no portal, no API, no docs, and returns two small JSON shapes. A
compromised client can reach nothing else on this listener, and the admin
listener need not be reachable from client networks at all (S2).

It also serves two PUBLIC files for the one-command install shown in the portal:
/dist/vc-agent and /dist/ca.pem. The command pins both by SHA-256."""

from __future__ import annotations

import json
import logging
import time

from fastapi import FastAPI
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from . import db as dbm
from . import ingest
from .config import Settings
from .models import EnrollRequest, Report
from .security import Lockout, RateLimiter, hash_secret, ip_allowed, parse_bearer
from .web_common import (
    BodyTooLarge,
    add_security_headers,
    client_ip,
    json_error,
    read_body,
)

log = logging.getLogger("vigicortex.ingest")


def create_app(settings: Settings) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    auth_lock = Lockout(max_fail=10, window=600, block=900)
    enroll_lock = Lockout(max_fail=5, window=600, block=900)
    host_rate = RateLimiter(limit=30, window=3600)
    ip_rate = RateLimiter(limit=600, window=3600)
    https = bool(settings.tls_cert) or settings.public_url.startswith("https://")

    @app.middleware("http")
    async def headers(request: Request, call_next):
        try:
            resp = await call_next(request)
        except Exception:
            log.exception("unhandled error on %s", request.url.path)
            resp = json_error(500, "internal error")
        return add_security_headers(resp, https)

    @app.get("/healthz")
    async def healthz(request: Request):
        # same source filter as enroll/report, so a client's preflight sees a refusal BEFORE enrolling
        ip = client_ip(request, settings.trusted_proxies)
        if not ip_allowed(ip, settings.ingest_allow_cidrs):
            return json_error(403, "forbidden")
        if not ip_rate.allow(ip):  # shares the report limiter
            return json_error(429, "rate limited", {"Retry-After": "60"})
        return {
            "ok": True,
            "server_time": int(time.time()),
        }  # lets clients check their clock

    @app.get("/dist/{name}")
    async def dist(request: Request, name: str):
        ip = client_ip(request, settings.trusted_proxies)
        if not ip_allowed(ip, settings.ingest_allow_cidrs):
            return json_error(403, "forbidden")
        if not ip_rate.allow(ip):  # before any disk read
            return json_error(429, "rate limited", {"Retry-After": "60"})
        if name not in ("vc-agent", "ca.pem"):
            return json_error(404, "not found")
        try:
            data = (settings.dist_dir / name).read_bytes()
        except OSError:
            return json_error(404, "not found")
        return Response(
            data,
            media_type="text/plain; charset=utf-8",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    @app.post("/api/v1/enroll")
    async def enroll(request: Request):
        ip = client_ip(request, settings.trusted_proxies)
        if not ip_allowed(ip, settings.ingest_allow_cidrs):
            return json_error(403, "forbidden")
        wait = enroll_lock.remaining(ip)
        if wait:
            return json_error(429, "too many attempts", {"Retry-After": str(wait)})
        try:
            body = json.loads(await read_body(request, 8192))
            req = EnrollRequest.model_validate(body)
        except (BodyTooLarge, ValueError, ValidationError):
            enroll_lock.fail(ip)
            return json_error(400, "bad request")

        def work():
            with dbm.session(settings.db_path) as c:
                return ingest.enroll(
                    c, req.code, req.hostname, req.machine, req.client_version
                )

        try:
            token, _hid = await run_in_threadpool(work)
        except ingest.IngestError as e:
            enroll_lock.fail(ip)
            return json_error(e.status, e.message)
        enroll_lock.ok(ip)
        return {"token": token, "interval": settings.cycle_seconds}

    @app.post("/api/v1/report")
    async def report(request: Request):
        ip = client_ip(request, settings.trusted_proxies)
        if not ip_allowed(ip, settings.ingest_allow_cidrs):
            return json_error(403, "forbidden")
        if not ip_rate.allow(
            "bt:" + ip
        ):  # its own Bearer bucket, apart from the public IP bucket
            return json_error(429, "rate limited", {"Retry-After": "60"})
        wait = auth_lock.remaining(ip)
        if wait:
            return json_error(429, "too many failures", {"Retry-After": str(wait)})
        token = parse_bearer(request.headers.get("authorization"))
        if not token:
            auth_lock.fail(ip)
            return json_error(401, "unauthorized")
        th = hash_secret(token)

        def lookup():
            with dbm.reader(settings.db_path) as c:
                return c.execute(
                    "SELECT * FROM hosts WHERE token_hash=? AND status='active'", (th,)
                ).fetchone()

        host = await run_in_threadpool(lookup)
        if host is None:
            auth_lock.fail(ip)
            return json_error(401, "unauthorized")
        auth_lock.ok(ip)
        if not host_rate.allow(host["name"]):
            return json_error(429, "rate limited", {"Retry-After": "300"})
        try:
            raw = await read_body(request, settings.max_body_bytes)
            rep = Report.model_validate(json.loads(raw))
        except BodyTooLarge:
            return json_error(413, "payload too large")
        except (ValueError, ValidationError):
            return json_error(422, "invalid report")

        def work():
            with dbm.session(settings.db_path) as c:
                h = c.execute(
                    "SELECT * FROM hosts WHERE id=?", (host["id"],)
                ).fetchone()
                return ingest.handle_report(c, h, rep, ip, settings)

        result = await run_in_threadpool(work)
        if "reject" in result:
            return json_error(*result["reject"])
        return JSONResponse(result)

    return app
