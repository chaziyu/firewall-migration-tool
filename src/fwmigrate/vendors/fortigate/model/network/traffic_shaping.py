from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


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


class FGTrafficClass(FGScopedSourceModel):
    class_id: int | None = None
    class_name: str | None = None
    vdom: str | None = "root"


class FGTrafficShaper(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    guaranteed_bandwidth: int | None = None
    maximum_bandwidth: int | None = None
    bandwidth_unit: str | None = None
    priority: str | None = None
    per_policy: str | None = None
    diffserv: str | None = None
    diffservcode: str | None = None
    dscp_marking_method: str | None = None
    exceed_bandwidth: str | None = None
    exceed_dscp: str | None = None
    maximum_dscp: str | None = None
    overhead: int | None = None
    cos_marking_method: int | None = None
    cos: str | None = None
    exceed_cos: str | None = None
    maximum_cos: str | None = None


class FGShapingProfile(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comment: str | None = None
    type: str | None = None
    default_class_id: int | None = None
    shaping_entries: list[FGShapingProfileEntry] = Field(default_factory=list)
