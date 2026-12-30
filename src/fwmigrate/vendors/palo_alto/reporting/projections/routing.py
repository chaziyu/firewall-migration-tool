"""Routing domain report projections (routers and static routes)."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.evidence import format_review_reasons
from ..common.identity import report_scope_id


def project_static_routes(context) -> Iterable[dict[str, Any]]:
    for route in context.derived.static_routes:
        yield {
            "name": route.name,
            "scope": report_scope_id(route),
            "router_type": route.router_type,
            "router_name": route.router_name,
            "vrf_name": route.vrf_name,
            "destination": route.destination,
            "nexthop_type": route.nexthop_type,
            "nexthop": route.nexthop,
            "nexthop_ip_address": route.nexthop_ip_address,
            "interface": route.interface,
            "metric": route.metric,
            "review": format_review_reasons(context, route),
        }


__all__ = ["project_static_routes"]
