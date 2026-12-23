"""Ingest schema. Everything a client sends is hostile: every field is typed,
pattern-checked and size-capped; unknown fields are dropped."""

from __future__ import annotations

import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from .security import clean_text

NAME = r"^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,127}$"
VER = r"^[A-Za-z0-9][A-Za-z0-9+.~:_-]{0,127}$"
HOST = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$"

MAX_PACKAGES = 20000
MAX_EVENTS = 300


class _M(BaseModel):
    model_config = ConfigDict(extra="ignore", str_strip_whitespace=True)


class OsInfo(_M):
    id: str = Field("", max_length=32, pattern=r"^[A-Za-z0-9._-]*$")
    id_like: str = Field("", max_length=64, pattern=r"^[A-Za-z0-9._ -]*$")
    version: str = Field("", max_length=32, pattern=r"^[A-Za-z0-9._-]*$")
    codename: str = Field("", max_length=32, pattern=r"^[A-Za-z0-9._-]*$")
    pretty: str = Field("", max_length=100)
    kernel: str = Field("", max_length=64, pattern=r"^[A-Za-z0-9._+~-]*$")
    reboot_required: bool = False

    @field_validator("pretty")
    @classmethod
    def _pretty(cls, v: str) -> str:
        return clean_text(v, 100)


class Pkg(_M):
    name: str = Field(pattern=NAME)
    version: str = Field(pattern=VER)
    source: str = Field(
        "", max_length=128, pattern=r"^([A-Za-z0-9][A-Za-z0-9+._:~-]*)?$"
    )
    srcversion: str = Field(
        "", max_length=128, pattern=r"^([A-Za-z0-9][A-Za-z0-9+.~:_-]*)?$"
    )
    arch: str = Field("", max_length=16, pattern=r"^[A-Za-z0-9_-]*$")


class Metrics(_M):
    load1: float | None = Field(None, ge=0, le=1e5)
    load5: float | None = Field(None, ge=0, le=1e5)
    load15: float | None = Field(None, ge=0, le=1e5)
    mem_pct: float | None = Field(None, ge=0, le=100)
    swap_pct: float | None = Field(None, ge=0, le=100)
    uptime_s: int | None = Field(None, ge=0, le=10**10)
    cpu_count: int | None = Field(None, ge=1, le=4096)


class Disk(_M):
    mount: str = Field(max_length=64)
    used_pct: float = Field(ge=0, le=100)
    avail_mb: int = Field(0, ge=0, le=10**9)

    @field_validator("mount")
    @classmethod
    def _m(cls, v: str) -> str:
        return clean_text(v, 64)


class Port(_M):
    proto: Literal["tcp", "udp", "tcp6", "udp6"]
    addr: str = Field(max_length=64)
    port: int = Field(ge=0, le=65535)
    proc: str = Field("", max_length=32)

    @field_validator("addr", "proc")
    @classmethod
    def _c(cls, v: str) -> str:
        return clean_text(v, 64)


class Container(_M):
    name: str = Field(max_length=64)
    image: str = Field("", max_length=128)
    state: str = Field("", max_length=16)
    status: str = Field("", max_length=64)
    restarts: int = Field(0, ge=0, le=10**7)
    health: str = Field("", max_length=16)
    image_id: str = Field("", max_length=160)
    created: str = Field("", max_length=40)
    ports: str = Field("", max_length=200)
    version: str = Field("", max_length=64)

    @field_validator("name", "image", "state", "status", "health")
    @classmethod
    def _c(cls, v: str) -> str:
        return clean_text(v, 128)

    @field_validator("image_id", "created", "ports", "version")
    @classmethod
    def _cv(cls, v: str) -> str:
        return clean_text(v, 200)


class LogEvent(_M):
    src: str = Field(max_length=64)
    tpl: str = Field(max_length=300)
    sev: Literal["err", "warn", "info"] = "info"
    n: int = Field(1, ge=1, le=10**7)
    ips: dict[str, int] = Field(default_factory=dict)
    sample: str = Field("", max_length=300)
    first: float | None = None
    last: float | None = None

    @field_validator("src", "tpl", "sample")
    @classmethod
    def _c(cls, v: str) -> str:
        return clean_text(v, 300)

    @field_validator("ips")
    @classmethod
    def _ips(cls, v: dict[str, int]) -> dict[str, int]:
        out: dict[str, int] = {}
        for ip, n in list(v.items())[:5]:
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                continue
            if isinstance(n, int) and 0 < n <= 10**7:
                out[ip] = n
        return out


class SourceStatus(_M):
    name: str = Field(max_length=40, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")
    type: Literal["file", "journal", "docker"]
    target: str = Field("", max_length=200)
    state: Literal["ok", "no-file", "unreadable", "invalid", "unavailable"] = "ok"

    @field_validator("target")
    @classmethod
    def _t(cls, v: str) -> str:
        return clean_text(v, 200)


class Collection(_M):
    """What the agent could read in this run (log-collection status; optional in a report)."""

    journal: Literal["ok", "off", "unavailable"] = "ok"
    journal_skipped: bool = False
    syslog_files: list[str] = Field(default_factory=list, max_length=10)
    docker: Literal["ok", "off", "none", "error", "rootless", "no-socket"] = "none"
    docker_detail: str = Field("", max_length=200)
    containers: int = Field(0, ge=0, le=10000)
    sources: list[SourceStatus] = Field(default_factory=list, max_length=50)
    read: dict[str, int] = Field(default_factory=dict)

    @field_validator("syslog_files")
    @classmethod
    def _f(cls, v: list[str]) -> list[str]:
        return [clean_text(x, 100) for x in v]

    @field_validator("docker_detail")
    @classmethod
    def _d(cls, v: str) -> str:
        return clean_text(v, 200)

    @field_validator("read")
    @classmethod
    def _r(cls, v: dict[str, int]) -> dict[str, int]:
        out: dict[str, int] = {}
        for k, n in list(v.items())[:200]:
            k = clean_text(str(k), 64)
            if k and isinstance(n, int) and 0 <= n <= 10**9:
                out[k] = n
        return out


class Report(_M):
    client_version: str = Field("", max_length=32, pattern=r"^[A-Za-z0-9._+-]*$")
    hostname: str = Field("", max_length=63, pattern=r"^([A-Za-z0-9][A-Za-z0-9._-]*)?$")
    machine: str = Field("", max_length=64, pattern=r"^[0-9a-f]*$")
    os: OsInfo = Field(default_factory=OsInfo)
    inventory_hash: str = Field("", max_length=64, pattern=r"^[0-9a-f]*$")
    packages: list[Pkg] | None = Field(None, max_length=MAX_PACKAGES)
    metrics: Metrics | None = None
    disks: list[Disk] = Field(default_factory=list, max_length=32)
    ports: list[Port] = Field(default_factory=list, max_length=200)
    containers: list[Container] = Field(default_factory=list, max_length=200)
    logs: list[LogEvent] = Field(default_factory=list, max_length=MAX_EVENTS)
    hygiene: list[str] = Field(default_factory=list, max_length=20)
    collection: Collection | None = None

    @field_validator("hygiene")
    @classmethod
    def _h(cls, v: list[str]) -> list[str]:
        return [clean_text(x, 120) for x in v]


class EnrollRequest(_M):
    code: str = Field(max_length=64)
    hostname: str = Field(max_length=63, pattern=HOST)
    machine: str = Field("", max_length=64, pattern=r"^[0-9a-f]*$")
    client_version: str = Field("", max_length=32, pattern=r"^[A-Za-z0-9._+-]*$")
