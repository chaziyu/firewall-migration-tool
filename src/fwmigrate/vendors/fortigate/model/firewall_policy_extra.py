from typing import Any

from pydantic import BaseModel, Field


class FGSecurityPolicy(BaseModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    action: str | None = None
    app_category: list[int] | None = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGProtocolOptionsProtocol(BaseModel):
    protocol: str
    ports: list[int] = Field(default_factory=list)
    status: str | None = None
    options: list[str] = Field(default_factory=list)
    inspect_all: str | None = None
    oversize_limit: int | None = None
    uncompressed_oversize_limit: int | None = None
    uncompressed_nest_limit: int | None = None
    scan_bzip2: str | None = None
    unset_fields: set[str] = Field(default_factory=set)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGProtocolOptionsProfile(BaseModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    protocols: list[FGProtocolOptionsProtocol] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGPerIPShaper(BaseModel):
    name: str
    vdom: str | None = "root"
    max_bandwidth: int | None = None
    bandwidth_unit: str | None = None
    max_concurrent_session: int | None = None
    max_concurrent_tcp_session: int | None = None
    max_concurrent_udp_session: int | None = None
    diffserv_forward: str | None = None
    diffserv_reverse: str | None = None
    diffservcode_forward: str | None = None
    diffservcode_rev: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGShapingPolicy(BaseModel):
    policy_id: int | None = None
    order: int = 0
    vdom: str | None = "root"
    status: str | None = None
    srcintf: list[str] = Field(default_factory=list)
    dstintf: list[str] = Field(default_factory=list)
    srcaddr: list[str] = Field(default_factory=list)
    dstaddr: list[str] = Field(default_factory=list)
    service: list[str] = Field(default_factory=list)
    schedule: str | None = None
    traffic_shaper: str | None = None
    traffic_shaper_reverse: str | None = None
    per_ip_shaper: str | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGShapingProfileEntry(BaseModel):
    id: int | None = None
    class_id: int | None = None
    priority: str | None = None
    guaranteed_bandwidth_percentage: int | None = None
    maximum_bandwidth_percentage: int | None = None
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGShapingProfile(BaseModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    type: str | None = None
    default_class_id: int | None = None
    shaping_entries: list[FGShapingProfileEntry] = Field(default_factory=list)
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)


class FGTrafficClass(BaseModel):
    class_id: int | None = None
    class_name: str | None = None
    vdom: str | None = "root"
    raw_extra: dict[str, Any] = Field(default_factory=dict)
    explicit_fields: set[str] = Field(default_factory=set)
