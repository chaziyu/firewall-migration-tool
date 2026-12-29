from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGMulticastInterface(FGScopedSourceModel):
    name: str
    pim_mode: str | None = None
    dr_priority: int | None = None
    hello_interval: int | None = None
    hello_holdtime: int | None = None
    igmp_version: int | None = None
    ttl_threshold: int | None = None
    passive: str | None = None
    multicast_flow: str | None = None
    static_group: str | None = None
    rpf_nbr_fail_back: str | None = None


class FGRouterMulticast(FGScopedSourceModel):
    vdom: str | None = "root"
    multicast_routing: str | None = None
    route_limit: int | None = None
    route_threshold: int | None = None
    interfaces: list[FGMulticastInterface] = Field(default_factory=list)
