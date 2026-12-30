from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, Field

from .dhcp import FGDHCPServer
from .dhcp_ipv6 import FGDHCPv6Server
from .fortiextender import FGFortiExtender
from .interface import FGInterface
from .ipam import FGSystemIPAM
from .sdn import FGSDNProxy
from .sdwan import FGSDWANSettings
from .traffic_shaping import FGPerIPShaper, FGShapingPolicy, FGShapingProfile, FGTrafficClass, FGTrafficShaper
from .zone import FGZone


DHCPServerObject = Annotated[FGDHCPServer | FGDHCPv6Server, Field(discriminator="address_family")]


class FGNetworkConfig(BaseModel):
    """Own the network source collections."""

    interfaces: list[FGInterface] = Field(default_factory=list)
    zones: list[FGZone] = Field(default_factory=list)
    per_ip_shapers: list[FGPerIPShaper] = Field(default_factory=list)
    shaping_policies: list[FGShapingPolicy] = Field(default_factory=list)
    shaping_profiles: list[FGShapingProfile] = Field(default_factory=list)
    traffic_classes: list[FGTrafficClass] = Field(default_factory=list)
    sdn_proxies: list[FGSDNProxy] = Field(default_factory=list)
    dhcp_servers: list[DHCPServerObject] = Field(default_factory=list)
    sdwan_settings: list[FGSDWANSettings] = Field(default_factory=list)
    virtual_wan_links: list[FGSDWANSettings] = Field(default_factory=list)
    ipam_settings: list[FGSystemIPAM] = Field(default_factory=list)
    fortiextenders: list[FGFortiExtender] = Field(default_factory=list)
    traffic_shapers: list[FGTrafficShaper] = Field(default_factory=list)
