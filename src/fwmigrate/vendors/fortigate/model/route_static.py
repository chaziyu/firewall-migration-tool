from typing import Any, Literal

from pydantic import BaseModel, Field


class FGStaticRoute(BaseModel):
    # Identity / context
    seq_num: int | None = None
    vdom: str | None = "root"
    address_family: Literal["ipv4", "ipv6"] = "ipv4"

    # Destination
    dst: str | None = None
    dstaddr: str | None = None

    # Forwarding path
    device: str | None = None
    gateway: str | None = None
    dynamic_gateway: str | None = None

    # Special forwarding behavior
    blackhole: str | None = None

    # Route preference
    distance: int | None = None
    priority: int | None = None

    # Routing context
    vrf: int | None = None
    sdwan_zone: list[str] = Field(default_factory=list)

    # Optional source-specific routing
    src: str | None = None
    preferred_source: str | None = None

    # State / metadata
    status: str | None = None
    comment: str | None = None

    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGRouterAccessListRule(BaseModel):
    id: int | None = None
    action: str | None = None
    prefix: str | None = None
    wildcard: str | None = None
    exact_match: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGRouterAccessList(BaseModel):
    name: str
    vdom: str | None = "root"
    comments: str | None = None
    rules: list[FGRouterAccessListRule] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGDNSDatabaseEntry(BaseModel):
    id: int | None = None
    status: str | None = None
    type: str | None = None
    ttl: int | None = None
    preference: int | None = None
    ip: str | None = None
    ipv6: str | None = None
    hostname: str | None = None
    canonical_name: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGDNSDatabase(BaseModel):
    name: str
    vdom: str | None = "root"
    status: str | None = None
    domain: str | None = None
    type: str | None = None
    view: str | None = None
    authoritative: str | None = None
    forwarder: list[str] = Field(default_factory=list)
    dns_entries: list[FGDNSDatabaseEntry] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)