from __future__ import annotations

from typing import Literal

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGIPv6VIP(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    address_family: Literal["ipv6"] = "ipv6"
    extip: str | None = None
    mappedip: str | None = None
    extport: str | None = None
    mappedport: str | None = None
    ipv4_mappedip: str | None = None
    ipv4_mappedport: str | None = None
    embedded_ipv4_address: str | None = None
    portforward: str | None = None
    protocol: str | None = None
    nat64: str | None = None
    nat66: str | None = None
    ndp_reply: str | None = None
    add_nat64_route: str | None = None
    nat_source_vip: str | None = None
    comment: str | None = None


class FGIPv6VIPGroup(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    address_family: Literal["ipv6"] = "ipv6"
    uuid: str | None = None
    color: int | None = None
    members: list[str] = Field(default_factory=list)
    comments: str | None = None
