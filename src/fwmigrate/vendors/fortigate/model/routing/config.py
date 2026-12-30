from __future__ import annotations

from pydantic import BaseModel, Field

from .bgp import FGBGPSettings
from .filters import FGASPathList, FGCommunityList, FGPrefixList, FGRouteMap, FGRouterAccessList
from .multicast import FGRouterMulticast
from .ospf import FGOSPFSettings, FGOSPFv3Settings
from .policy_route import FGPolicyRoute
from .rip import FGRIPSettings
from .settings import FGRouterSettings
from .static_route import FGStaticRoute


class FGRoutingConfig(BaseModel):
    """Own the routing source collections."""

    router_settings: list[FGRouterSettings] = Field(default_factory=list)
    static_routes: list[FGStaticRoute] = Field(default_factory=list)
    router_access_lists: list[FGRouterAccessList] = Field(default_factory=list)
    bgp_settings: list[FGBGPSettings] = Field(default_factory=list)
    ospf_settings: list[FGOSPFSettings] = Field(default_factory=list)
    ospf_ipv6_settings: list[FGOSPFv3Settings] = Field(default_factory=list)
    rip_settings: list[FGRIPSettings] = Field(default_factory=list)
    policy_routes: list[FGPolicyRoute] = Field(default_factory=list)
    prefix_lists: list[FGPrefixList] = Field(default_factory=list)
    route_maps: list[FGRouteMap] = Field(default_factory=list)
    as_path_lists: list[FGASPathList] = Field(default_factory=list)
    community_lists: list[FGCommunityList] = Field(default_factory=list)
    router_multicast: list[FGRouterMulticast] = Field(default_factory=list)
