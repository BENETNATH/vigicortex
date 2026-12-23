"""Security primitives: secrets, password hashing, lockout, rate limits, text hygiene."""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import secrets
import threading
import time

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**15, 8, 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
# each scrypt computation holds 128*N*r = 32 MB: without a bound, a burst of sign-in attempts
# (one per worker thread, 40 by default) needs > 1 GB and the kernel kills the hub (MemoryMax=512M)
_SCRYPT_SLOTS = threading.BoundedSemaphore(2)


# ------------------------------------------------------------------ secrets --
def new_token(prefix: str = "vct") -> str:
    """High-entropy bearer token (256 bits)."""
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def new_enroll_code() -> str:
    """Single-use enrollment code, 80 bits: VC-XXXX-XXXX-XXXX-XXXX."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I
    raw = "".join(secrets.choice(alphabet) for _ in range(16))
    return "VC-" + "-".join(raw[i : i + 4] for i in range(0, 16, 4))


def normalize_code(code: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (code or "").upper())


def hash_secret(value: str) -> str:
    """SHA-256 hex. Only used for high-entropy random secrets (tokens, codes),
    never for human passwords."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


# ---------------------------------------------------------------- passwords --
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    with _SCRYPT_SLOTS:
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=_SCRYPT_N,
            r=_SCRYPT_R,
            p=_SCRYPT_P,
            maxmem=_SCRYPT_MAXMEM,
            dklen=32,
        )
    b = lambda x: base64.b64encode(x).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${b(salt)}${b(dk)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, want = stored.split("$")
        if scheme != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        if n > 2**20 or r > 16 or p > 4:  # refuse absurd cost parameters
            return False
        with _SCRYPT_SLOTS:
            dk = hashlib.scrypt(
                password.encode("utf-8"),
                salt=base64.b64decode(salt),
                n=n,
                r=r,
                p=p,
                maxmem=_SCRYPT_MAXMEM * 4,
                dklen=32,
            )
        return hmac.compare_digest(dk, base64.b64decode(want))
    except (ValueError, TypeError):
        return False


def parse_basic(header: str | None) -> tuple[str, str] | None:
    if not header or not header.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
        user, _, pw = raw.partition(":")
        return user, pw
    except (ValueError, UnicodeDecodeError):
        return None


def parse_bearer(header: str | None) -> str | None:
    if not header or not header.lower().startswith("bearer "):
        return None
    tok = header[7:].strip()
    return tok if 10 <= len(tok) <= 200 else None


# -------------------------------------------------------- lockout / limiter --
class Lockout:
    """Per-key failure counter: `max_fail` failures within `window` seconds
    block the key for `block` seconds. In-memory (a restart clears it)."""

    def __init__(self, max_fail: int = 5, window: int = 600, block: int = 900):
        self.max_fail, self.window, self.block = max_fail, window, block
        self._fails: dict[str, list[float]] = {}
        self._blocked: dict[str, float] = {}
        self._lock = threading.Lock()

    def remaining(self, key: str, now: float | None = None) -> int:
        now = now if now is not None else time.time()
        with self._lock:
            until = self._blocked.get(key, 0)
            if until > now:
                return int(until - now) + 1
            self._blocked.pop(key, None)
            return 0

    def fail(self, key: str, now: float | None = None) -> None:
        now = now if now is not None else time.time()
        with self._lock:
            hist = [t for t in self._fails.get(key, []) if now - t < self.window]
            hist.append(now)
            self._fails[key] = hist
            if len(hist) >= self.max_fail:
                self._blocked[key] = now + self.block
                self._fails.pop(key, None)
            if (
                len(self._fails) > 10000 or len(self._blocked) > 10000
            ):  # bound memory under spraying
                self._prune(now)

    def _prune(self, now: float) -> None:
        """Forget only what no longer counts (never clear everything: spraying many addresses must
        not reset the counter of the one being attacked); then, if still too big, the addresses with
        the fewest failures (a spray of one try each), and the blocks that end first."""
        self._fails = {
            k: v for k, v in self._fails.items() if v and now - v[-1] < self.window
        }
        self._blocked = {k: t for k, t in self._blocked.items() if t > now}
        for d, rank in (
            (self._fails, lambda kv: (len(kv[1]), kv[1][-1])),
            (self._blocked, lambda kv: kv[1]),
        ):
            if len(d) > 10000:
                for k, _ in sorted(d.items(), key=rank)[: len(d) - 10000]:
                    del d[k]

    def ok(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)


class RateLimiter:
    """Sliding window: at most `limit` events per `window` seconds per key."""

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        with self._lock:
            hist = [t for t in self._hits.get(key, []) if now - t < self.window]
            if len(hist) >= self.limit:
                self._hits[key] = hist
                return False
            hist.append(now)
            self._hits[key] = hist
            if (
                len(self._hits) > 20000
            ):  # forget idle keys only (a clear() would reset every limit)
                self._hits = {
                    k: v
                    for k, v in self._hits.items()
                    if v and now - v[-1] < self.window
                }
                if len(self._hits) > 20000:
                    for k, _ in sorted(
                        self._hits.items(), key=lambda kv: (len(kv[1]), kv[1][-1])
                    )[: len(self._hits) - 20000]:
                        del self._hits[k]
            return True


# ------------------------------------------------------------------ network --
def ip_allowed(ip: str, cidrs: tuple[str, ...]) -> bool:
    """Empty allowlist = everybody. Invalid CIDRs fail closed."""
    if not cidrs:
        return True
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


# ------------------------------------------------------------ text hygiene --
_CTRL = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)


def clean_text(value, maxlen: int = 300, multiline: bool = False) -> str:
    """Strip control/bidi characters and cap the length. Used on EVERY
    client-provided string before it reaches the database."""
    s = value if isinstance(value, str) else ("" if value is None else str(value))
    if not multiline:
        s = s.replace("\n", " ").replace("\r", " ").replace("\t", " ")
    s = _CTRL.sub("", s)
    return s[:maxlen]
