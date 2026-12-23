"""Shared HTTP plumbing: client IP, body limits, security headers."""

from __future__ import annotations

import ipaddress
import zlib

from starlette.requests import Request
from starlette.responses import JSONResponse, Response


class BodyTooLarge(Exception):
    pass


def client_ip(request: Request, trusted_proxies: tuple[str, ...]) -> str:
    """Peer address; X-Forwarded-For is honoured ONLY when the direct peer is a
    configured trusted proxy (otherwise it is attacker-controlled)."""
    peer = request.client.host if request.client else ""
    if peer and trusted_proxies:
        try:
            addr = ipaddress.ip_address(peer)
            if any(
                addr in ipaddress.ip_network(p, strict=False) for p in trusted_proxies
            ):
                xff = request.headers.get("x-forwarded-for", "")
                if xff:
                    cand = xff.split(",")[-1].strip()  # rightmost = added by our proxy
                    ipaddress.ip_address(cand)
                    return cand
        except ValueError:
            pass
    return peer or "0.0.0.0"


async def read_body(request: Request, limit: int) -> bytes:
    """Read the request body with a hard cap, transparently gunzipping with a
    cap on the DECOMPRESSED size too (zip-bomb defence)."""
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > limit:
        raise BodyTooLarge
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > limit:
            raise BodyTooLarge
    enc = request.headers.get("content-encoding", "").lower()
    if enc == "gzip":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        try:
            out = d.decompress(bytes(raw), limit + 1)
        except zlib.error as e:
            raise ValueError("bad gzip body") from e
        if len(out) > limit or d.unconsumed_tail:
            raise BodyTooLarge
        return out
    if enc not in ("", "identity"):
        raise ValueError("unsupported content-encoding")
    return bytes(raw)


def json_error(status: int, message: str, headers: dict | None = None) -> JSONResponse:
    return JSONResponse({"error": message}, status_code=status, headers=headers)


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
    "Cache-Control": "no-store",
}
PORTAL_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


def add_security_headers(
    response: Response, https: bool, portal: bool = False
) -> Response:
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    if portal:
        response.headers.setdefault("Content-Security-Policy", PORTAL_CSP)
    else:
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
        )
    if https:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    return response
