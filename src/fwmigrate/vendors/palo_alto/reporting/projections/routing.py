"""Routing domain report projections (routers and static routes)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.evidence import format_review_reasons
from ..common.identity import report_scope_id
from ...identity import source_identity


def project_static_routes(context) -> Iterable[dict[str, Any]]:
    for route in (
        *(
            route
            for router in context.config.routing.virtual_routers
            for route in router.static_routes or ()
        ),
        *(
            route
            for router in context.config.routing.logical_routers
            for vrf in router.vrfs or ()
            for route in vrf.static_routes or ()
        ),
    ):
        yield {
            "name": route.name,
            "scope": report_scope_id(route),
            "source_identity": list(source_identity(route)),
            "source_path": route.source_path,
            "source_order": route.source_order,
            "router_type": route.router_type,
            "router_name": route.router_name,
            "vrf_name": route.vrf_name,
            "destination": route.destination,
            "nexthop_type": route.nexthop_type,
            "nexthop": route.nexthop,
            "nexthop_ip_address": route.nexthop_ip_address,
            "interface": route.interface,
            "address_family": route.address_family,
            "admin_distance": route.admin_distance,
            "metric": route.metric,
            "route_table": route.route_table,
            "bfd_profile": route.bfd_profile,
            "review": format_review_reasons(context, route),
        }


__all__ = ["project_static_routes"]
