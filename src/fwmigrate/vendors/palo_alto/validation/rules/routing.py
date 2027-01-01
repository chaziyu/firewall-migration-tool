"""Routing domain validation rules (routers, static routes, PBF)."""

from __future__ import annotations

from typing import Any

from ...identity import source_identity
from ..collector import PANValidationCollector
from ..common.constraints import validate_ip
from ..common.identity import check_duplicate_names, scope_key
from ..context import PANValidationContext


def validate_routing(context: PANValidationContext, collector: PANValidationCollector) -> None:
    routing = context.config.routing
    for family, items in (
        ("virtual-router", routing.virtual_routers),
        ("logical-router", routing.logical_routers),
        ("pbf-rule", routing.pbf_rules),
    ):
        check_duplicate_names(collector, family, items)

    route_names: dict[tuple[str, str | None, str | None, str | None, str], Any] = {}
    static_routes = tuple(
        route for router in context.config.routing.virtual_routers
        for route in router.static_routes or ()
    ) + tuple(
        route for router in context.config.routing.logical_routers
        for vrf in router.vrfs or ()
        for route in vrf.static_routes or ()
    )
    for route in static_routes:
        route_id = source_identity(route)
        if route.name:
            key = (scope_key(route), route.router_type, route.router_name, route.vrf_name, route.name)
            if key in route_names:
                owner = "/".join(value for value in key[1:4] if value) or "<unknown-router>"
                collector.add(
                    "error",
                    "identity",
                    f"duplicate static route name {route.name!r} in {owner}",
                    route,
                    "name",
                    code="PAN_DUPLICATE_OBJECT",
                    object_type="route",
                )
            else:
                route_names[key] = route
        if (
            route.destination
            and (route_id, "destination", route.destination) not in context.network_address_references
            and not validate_ip(route.destination)
        ):
            collector.add(
                "error",
                "route",
                f"malformed route destination: {route.destination!r}",
                route,
                "destination",
                code="PAN_INVALID_ADDRESS",
                evidence=route.destination,
            )
        if (
            route.nexthop_ip_address
            and (route_id, "nexthop_ip_address", route.nexthop_ip_address) not in context.network_address_references
            and not validate_ip(route.nexthop_ip_address, ranges=False)
        ):
            collector.add(
                "error",
                "route",
                f"malformed next-hop IP: {route.nexthop_ip_address!r}",
                route,
                "nexthop_ip_address",
                code="PAN_INVALID_ADDRESS",
                evidence=route.nexthop_ip_address,
            )


__all__ = ["validate_routing"]
