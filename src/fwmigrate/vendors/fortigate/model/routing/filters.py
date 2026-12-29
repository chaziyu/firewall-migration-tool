from __future__ import annotations

from pydantic import Field

from ..common.base import FGScopedSourceModel


class FGRouterAccessListRule(FGScopedSourceModel):
    id: int | None = None
    action: str | None = None
    prefix: str | None = None
    wildcard: str | None = None
    exact_match: str | None = None


class FGPrefixListRule(FGScopedSourceModel):
    id: int | None = None
    action: str | None = None
    prefix: str | None = None
    prefix6: str | None = None
    ge: int | None = None
    le: int | None = None
    flags: int | None = None


class FGRouteMapRule(FGScopedSourceModel):
    id: int | None = None
    action: str | None = None
    match_as_path: str | None = None
    match_community: str | None = None
    match_community_exact: str | None = None
    match_interface: str | None = None
    match_ip_address: str | None = None
    match_ip_nexthop: str | None = None
    match_ip6_address: str | None = None
    match_ip6_nexthop: str | None = None
    match_metric: int | None = None
    match_origin: str | None = None
    match_route_type: str | None = None
    match_tag: int | None = None
    match_vrf: int | None = None
    set_aggregator_as: str | None = None
    set_aggregator_ip: str | None = None
    set_aspath: str | None = None
    set_aspath_action: str | None = None
    set_atomic_aggregate: str | None = None
    set_community: str | None = None
    set_community_additive: str | None = None
    set_community_delete: str | None = None
    set_dampening_max_suppress: str | None = None
    set_extcommunity_rt: str | None = None
    set_extcommunity_soo: str | None = None
    set_ip_nexthop: str | None = None
    set_ip6_nexthop: str | None = None
    set_ip6_nexthop_local: str | None = None
    set_local_preference: int | None = None
    set_metric: int | None = None
    set_metric_type: str | None = None
    set_origin: str | None = None
    set_origin_as: int | None = None
    set_originator_id: str | None = None
    set_route_tag: str | None = None
    set_tag: int | None = None
    set_weight: int | None = None


class FGASPathListRule(FGScopedSourceModel):
    id: int | None = None
    action: str | None = None
    regexp: str | None = None


class FGCommunityListRule(FGScopedSourceModel):
    id: int | None = None
    action: str | None = None
    match: str | None = None
    regexp: str | None = None


class FGRouterAccessList(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comments: str | None = None
    rules: list[FGRouterAccessListRule] = Field(default_factory=list)


class FGPrefixList(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    address_family: str = "ipv4"
    comments: str | None = None
    rules: list[FGPrefixListRule] = Field(default_factory=list)


class FGRouteMap(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    comments: str | None = None
    rules: list[FGRouteMapRule] = Field(default_factory=list)


class FGASPathList(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    rules: list[FGASPathListRule] = Field(default_factory=list)


class FGCommunityList(FGScopedSourceModel):
    name: str
    vdom: str | None = "root"
    type: str | None = None
    rules: list[FGCommunityListRule] = Field(default_factory=list)
