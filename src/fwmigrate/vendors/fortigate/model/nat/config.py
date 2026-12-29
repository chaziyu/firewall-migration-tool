from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, Field

from .central_snat import FGCentralSNAT
from .ip_pool import FGIPPool
from .ip_pool_ipv6 import FGIPv6Pool
from .vip import FGLDBMonitor, FGVIP, FGVIPGroup
from .vip_ipv6 import FGIPv6VIP, FGIPv6VIPGroup


VIPObject = Annotated[FGVIP | FGIPv6VIP, Field(discriminator="address_family")]
VIPGroupObject = Annotated[FGVIPGroup | FGIPv6VIPGroup, Field(discriminator="address_family")]
IPPoolObject = Annotated[FGIPPool | FGIPv6Pool, Field(discriminator="address_family")]


class FGNATConfig(BaseModel):
    """Own the nat source collections."""

    ip_pools: list[IPPoolObject] = Field(default_factory=list)
    vips: list[VIPObject] = Field(default_factory=list)
    vip_groups: list[VIPGroupObject] = Field(default_factory=list)
    central_snat_rules: list[FGCentralSNAT] = Field(default_factory=list)
    ldb_monitors: list[FGLDBMonitor] = Field(default_factory=list)
