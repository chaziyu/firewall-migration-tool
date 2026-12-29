"""Read-only family projections for consumers with family-specific behaviour."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TYPE_CHECKING, TypeVar

from ..model.nat.ip_pool import FGIPPool
from ..model.nat.ip_pool_ipv6 import FGIPv6Pool
from ..model.nat.vip import FGVIP, FGVIPGroup
from ..model.nat.vip_ipv6 import FGIPv6VIP, FGIPv6VIPGroup
from ..model.network.dhcp import FGDHCPServer
from ..model.network.dhcp_ipv6 import FGDHCPv6Server

if TYPE_CHECKING:
    from ..model.config import FortiGateConfig

T = TypeVar("T")


def _of_type(records: Iterable[object], model_type: type[T]) -> tuple[T, ...]:
    return tuple(record for record in records if isinstance(record, model_type))


def ipv4_vips(config: FortiGateConfig) -> tuple[FGVIP, ...]:
    return _of_type(getattr(config, "vips", ()), FGVIP)


def ipv6_vips(config: FortiGateConfig) -> tuple[FGIPv6VIP, ...]:
    return _of_type(getattr(config, "vips", ()), FGIPv6VIP)


def ipv4_vip_groups(config: FortiGateConfig) -> tuple[FGVIPGroup, ...]:
    return _of_type(getattr(config, "vip_groups", ()), FGVIPGroup)


def ipv6_vip_groups(config: FortiGateConfig) -> tuple[FGIPv6VIPGroup, ...]:
    return _of_type(getattr(config, "vip_groups", ()), FGIPv6VIPGroup)


def ipv4_ip_pools(config: FortiGateConfig) -> tuple[FGIPPool, ...]:
    return _of_type(getattr(config, "ip_pools", ()), FGIPPool)


def ipv6_ip_pools(config: FortiGateConfig) -> tuple[FGIPv6Pool, ...]:
    return _of_type(getattr(config, "ip_pools", ()), FGIPv6Pool)


def ipv4_dhcp_servers(config: FortiGateConfig) -> tuple[FGDHCPServer, ...]:
    return _of_type(getattr(config, "dhcp_servers", ()), FGDHCPServer)


def ipv6_dhcp_servers(config: FortiGateConfig) -> tuple[FGDHCPv6Server, ...]:
    return _of_type(getattr(config, "dhcp_servers", ()), FGDHCPv6Server)
