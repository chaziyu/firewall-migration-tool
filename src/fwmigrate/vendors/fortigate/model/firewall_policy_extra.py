from typing import Any

from .base import FGScopedSourceModel
from pydantic import BaseModel, Field


class FGSecurityPolicy(FGScopedSourceModel):
    policy_id: int | None = None
    vdom: str | None = "root"
    action: str | None = None
    app_category: list[int] | None = Field(default_factory=list)


class FGProtocolOptionsProtocol(FGScopedSourceModel):
    protocol: str
    ports: list[int] = Field(default_factory=list)
    status: str | None = None
    options: list[str] = Field(default_factory=list)
    inspect_all: str | None = None
    oversize_limit: int | None = None
    uncompressed_oversize_limit: int | None = None
    uncompressed_nest_limit: int | None = None
    scan_bzip2: str | None = None


class FGProtocolOptionsProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    protocols: list[FGProtocolOptionsProtocol] = Field(default_factory=list)


class FGPerIPShaper(FGScopedSourceModel):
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


class FGShapingPolicy(FGScopedSourceModel):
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


class FGShapingProfileEntry(FGScopedSourceModel):
    id: int | None = None
    class_id: int | None = None
    priority: str | None = None
    guaranteed_bandwidth_percentage: int | None = None
    maximum_bandwidth_percentage: int | None = None


class FGShapingProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    type: str | None = None
    default_class_id: int | None = None
    shaping_entries: list[FGShapingProfileEntry] = Field(default_factory=list)


class FGTrafficClass(FGScopedSourceModel):
    class_id: int | None = None
    class_name: str | None = None
    vdom: str | None = "root"
