from __future__ import annotations

from typing import Literal

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGDHCPv6Range(FGScopedSourceModel):
    id: int | None = None
    start_ip: str | None = None
    end_ip: str | None = None


class FGDHCPv6PrefixRange(FGScopedSourceModel):
    id: int | None = None
    start_prefix: str | None = None
    end_prefix: str | None = None
    prefix_length: int | None = None


class FGDHCPv6Option(FGScopedSourceModel):
    id: int | None = None
    code: int | None = None
    type: str | None = None
    ip6: str | None = None
    value: str | None = None


class FGDHCPv6Server(FGScopedSourceModel):
    address_family: Literal["ipv6"] = "ipv6"
    id: int | None = None
    vdom: str | None = "root"
    interface: str | None = None
    status: str | None = None
    subnet: str | None = None
    ip_mode: str | None = None
    prefix_mode: str | None = None
    rapid_commit: str | None = None
    lease_time: int | None = None
    dns_service: str | None = None
    dns_search_list: str | None = None
    dns_server1: str | None = None
    dns_server2: str | None = None
    dns_server3: str | None = None
    dns_server4: str | None = None
    domain: str | None = None
    ip_ranges: list[FGDHCPv6Range] = Field(default_factory=list)
    prefix_ranges: list[FGDHCPv6PrefixRange] = Field(default_factory=list)
    options: list[FGDHCPv6Option] = Field(default_factory=list)
