"""Routing domain reference collection (virtual routers, logical routers, static routes, PBF)."""

from __future__ import annotations

from types import SimpleNamespace

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..index import ReferenceIndex
from ..models import PANReferenceResolution
from ..resolver import (
    append_network_address_reference,
    resolve_interface_reference,
    resolve_reference,
)
from .firewall import collect_extended_rule_references


def _iter_static_routes(config: PANOSConfig):
    for router in config.routing.virtual_routers:
        yield from router.static_routes or ()
    for router in config.routing.logical_routers:
        for vrf in router.vrfs or ():
            yield from vrf.static_routes or ()


def collect_routing_references(
    config: PANOSConfig,
    index: ReferenceIndex,
    result: list[PANReferenceResolution],
) -> None:
    present_families = index.present_families

    for router in config.routing.virtual_routers:
        for name in router.interfaces or ():
            result.append(resolve_interface_reference(index, router, "interfaces", name, owner_family="virtual-router"))

    for router in config.routing.logical_routers:
        for vrf_index, vrf in enumerate(router.vrfs or ()):
            owner = SimpleNamespace(
                name=f"{router.name or ''}/{vrf.name or ''}",
                scope=router.scope,
                source_path=f"{router.source_path}/vrf/entry[{vrf.name or ''}][{vrf_index}]",
                source_order=vrf_index,
            )
            for name in vrf.interfaces or ():
                result.append(resolve_interface_reference(index, owner, "interfaces", name, owner_family="logical-router-vrf"))

    for route in _iter_static_routes(config):
        for field in ("destination", "nexthop_ip_address"):
            append_network_address_reference(result, index, route, field, getattr(route, field), "route")
        if route.interface:
            result.append(resolve_interface_reference(index, route, "interface", route.interface, owner_family="static-route"))
        if route.bfd_profile:
            result.append(
                resolve_reference(
                    index,
                    route,
                    "bfd_profile",
                    route.bfd_profile,
                    ("bfd-profile",),
                    owner_family="static-route",
                    source_only="bfd-profile" not in present_families,
                )
            )
        if route.nexthop and route.nexthop_type == "next-vr":
            result.append(resolve_reference(index, route, "nexthop", route.nexthop, ("virtual-router",), owner_family="static-route"))
        elif route.nexthop and route.nexthop_type == "next-lr":
            result.append(resolve_reference(index, route, "nexthop", route.nexthop, ("logical-router",), owner_family="static-route"))

    collect_extended_rule_references(config.routing.pbf_rules, "pbf-rule", index, result)


__all__ = ["collect_routing_references"]
