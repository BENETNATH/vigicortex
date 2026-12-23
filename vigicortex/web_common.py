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


def _member(ip: str, cidrs: tuple[str, ...]) -> bool:
    """True if `ip` is in one of `cidrs` (an empty list contains nothing; bad entries never match)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for c in cidrs:
        try:
            if addr in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


_warned_no_xff: set = set()


def admin_access(
    request: Request,
    trusted_proxies: tuple[str, ...],
    allow_cidrs: tuple[str, ...],
    plain_http: bool,
    log=None,
) -> str:
    """Who may talk to the admin listener. Returns "" when allowed, else the reason for a 403.

    * VC_ADMIN_ALLOW_CIDRS is checked against the REAL client: the peer itself, or, when the peer
      is one of VC_TRUSTED_PROXIES, the address that proxy puts in X-Forwarded-For. The proxy's
      own address need not be listed; listing it exactly (one address) means "whoever the proxy
      lets through" (its own ACL decides).
    * Plain HTTP (VC_ADMIN_TLS=0): passwords would travel in clear, so a direct connection is
      accepted only from loopback, from a trusted proxy or, when no proxy is declared, from an
      address of the allow list (the proxy, listed there by older configurations)."""
    peer = request.client.host if request.client else ""
    via_proxy = bool(trusted_proxies) and _member(peer, trusted_proxies)
    if (
        via_proxy
        and not request.headers.get("x-forwarded-for")
        and log is not None
        and peer not in _warned_no_xff
        and len(_warned_no_xff) < 64
    ):
        _warned_no_xff.add(peer)
        log.warning(
            "reverse proxy %s sends no X-Forwarded-For: every user appears as %s (lockouts "
            "and VC_ADMIN_ALLOW_CIDRS then apply to the proxy). Add `option forwardfor` "
            "(HAProxy) or the equivalent.",
            peer,
            peer,
        )
    if (
        plain_http
        and not _is_loopback(peer)
        and not via_proxy
        and (trusted_proxies or not _member(peer, allow_cidrs))
    ):
        return "plain-HTTP portal: only the reverse proxy may connect"
    if not allow_cidrs:
        return ""
    if _member(client_ip(request, trusted_proxies), allow_cidrs):
        return ""
    if via_proxy and any(_exact_host(c) == peer for c in allow_cidrs):
        return ""
    return "forbidden"


def _exact_host(cidr: str) -> str:
    try:
        n = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return ""
    return str(n.network_address) if n.prefixlen == n.max_prefixlen else ""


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
