from __future__ import annotations

from typing import Any

from ..common.base import PANNamedSourceModel, PANNestedSourceModel
from .bgp import PANBGPConfig
from .ospf import PANOSPFConfig, PANOSPFv3Config
from .rip import PANRIPConfig
from .static_route import PANStaticRoute


class PANRedistributionProfile(PANNestedSourceModel):
    name: str | None = None
    priority: str | None = None
    action: str | None = None
    filter_type: list[str] | None = None
    interfaces: list[str] | None = None
    destinations: list[str] | None = None


class PANVirtualRouter(PANNamedSourceModel):
    interfaces: list[str] | None = None
    static_routes: list[PANStaticRoute] | None = None
    bgp: PANBGPConfig | None = None
    ospf: PANOSPFConfig | None = None
    ospfv3: PANOSPFv3Config | None = None
    rip: PANRIPConfig | None = None
    redistribution_profiles: list[PANRedistributionProfile] | None = None
    ecmp: dict[str, Any] | None = None
    admin_dists: dict[str, Any] | None = None
