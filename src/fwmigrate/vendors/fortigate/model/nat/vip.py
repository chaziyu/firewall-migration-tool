from __future__ import annotations

from typing import Literal

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGVIPRealServer(FGScopedSourceModel):
    """Real server used by load-balancing/server-load-balance VIPs."""

    id: int | None = None

    ip: str | None = None
    address: str | None = None
    port: int | None = None

    status: str | None = None
    weight: int | None = None

    monitor: list[str] = Field(default_factory=list)


class FGVIPGroup(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    address_family: Literal["ipv4"] = "ipv4"

    uuid: str | None = None

    interface: str | None = None
    members: list[str] = Field(default_factory=list)

    comments: str | None = None


class FGLDBMonitor(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    type: str | None = None
    interval: int | None = None
    timeout: int | None = None
    retry: int | None = None
    port: int | None = None
    src_ip: str | None = None
    http_get: str | None = None
    http_match: str | None = None
    http_max_redirects: int | None = None
    dns_protocol: str | None = None
    dns_request_domain: str | None = None
    dns_match_ip: str | None = None


class FGVIP(FGScopedSourceModel):
    portmapping_type: str | None = None
    name: str
    vdom: str | None = "root"
    address_family: Literal["ipv4"] = "ipv4"

    # Identity / state
    uuid: str | None = None
    status: str | None = None

    # VIP behavior
    type: str | None = None

    # External/public side
    extip: str | None = None
    extaddr: list[str] = Field(default_factory=list)
    extintf: str | None = None

    # Internal/mapped side
    mappedip: list[str] = Field(default_factory=list)
    mapped_addr: str | None = None

    # Port forwarding
    portforward: str | None = None
    protocol: str | None = None
    extport: str | None = None
    mappedport: str | None = None

    # NAT / ARP behavior
    arp_reply: str | None = None
    nat_source_vip: str | None = None

    # Service-based VIP
    service: list[str] = Field(default_factory=list)

    # Load balancing
    ldb_method: str | None = None
    server_type: str | None = None
    monitor: list[str] = Field(default_factory=list)
    realservers: list[FGVIPRealServer] = Field(default_factory=list)

    # Description
    comment: str | None = None
