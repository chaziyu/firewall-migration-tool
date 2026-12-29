"""Explicit extraction ownership for the routing domain."""

from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.binding import (
    ExtractionBinding,
    TypedSourceSpec,
)
from fwmigrate.vendors.fortigate.extraction.routing.dynamic import (
    extract_bgp_settings,
    extract_ospf_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.filters import (
    extract_as_path_lists,
    extract_community_lists,
    extract_prefix_lists,
    extract_route_maps,
    extract_router_access_lists,
)
from fwmigrate.vendors.fortigate.extraction.routing.multicast import (
    extract_router_multicast_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.ospf import (
    extract_ospf_ipv6_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.policy_route import (
    extract_policy_routes,
)
from fwmigrate.vendors.fortigate.extraction.routing.rip import extract_rip_settings
from fwmigrate.vendors.fortigate.extraction.routing.settings import (
    extract_router_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.static_route import (
    extract_static_routes,
)

BINDINGS = (
    ExtractionBinding(
        binding_id="routing.router_settings",
        order=32,
        domain="routing",
        handler=extract_router_settings,
        projections=(
            TypedSourceSpec("router setting", ("routing", "router_settings"), object_field=None, inventory_order=60),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.bgp_settings",
        order=59,
        domain="routing",
        handler=extract_bgp_settings,
        projections=(
            TypedSourceSpec("router bgp", ("routing", "bgp_settings"), object_field=None, inventory_order=194),
            TypedSourceSpec(
                "router bgp neighbor",
                ("routing", "bgp_settings"),
                nested_fields=("neighbors",),
                object_field="ip",
                inventory_order=195,
            ),
            TypedSourceSpec(
                "router bgp neighbor-group",
                ("routing", "bgp_settings"),
                nested_fields=("neighbor_groups",),
                object_field="ip",
                inventory_order=196,
            ),
            TypedSourceSpec(
                "router bgp network",
                ("routing", "bgp_settings"),
                nested_fields=("networks",),
                object_field="id",
                inventory_order=197,
            ),
            TypedSourceSpec(
                "router bgp network6",
                ("routing", "bgp_settings"),
                nested_fields=("networks6",),
                object_field="id",
                inventory_order=198,
            ),
            TypedSourceSpec(
                "router bgp redistribute",
                ("routing", "bgp_settings"),
                nested_fields=("redistribute",),
                inventory_order=199,
            ),
            TypedSourceSpec(
                "router bgp redistribute6",
                ("routing", "bgp_settings"),
                nested_fields=("redistribute6",),
                inventory_order=200,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.ospf_settings",
        order=60,
        domain="routing",
        handler=extract_ospf_settings,
        projections=(
            TypedSourceSpec("router ospf", ("routing", "ospf_settings"), object_field=None, inventory_order=201),
            TypedSourceSpec(
                "router ospf area",
                ("routing", "ospf_settings"),
                nested_fields=("areas",),
                object_field="id",
                inventory_order=202,
            ),
            TypedSourceSpec(
                "router ospf ospf-interface",
                ("routing", "ospf_settings"),
                nested_fields=("ospf_interfaces",),
                inventory_order=203,
            ),
            TypedSourceSpec(
                "router ospf network",
                ("routing", "ospf_settings"),
                nested_fields=("networks",),
                object_field="id",
                inventory_order=204,
            ),
            TypedSourceSpec(
                "router ospf redistribute",
                ("routing", "ospf_settings"),
                nested_fields=("redistribute",),
                inventory_order=205,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.ospf_ipv6_settings",
        order=61,
        domain="routing",
        handler=extract_ospf_ipv6_settings,
        projections=(
            TypedSourceSpec("router ospf6", ("routing", "ospf_ipv6_settings"), object_field=None, inventory_order=206),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.rip_settings",
        order=62,
        domain="routing",
        handler=extract_rip_settings,
        projections=(
            TypedSourceSpec("router rip", ("routing", "rip_settings"), object_field=None, inventory_order=207),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.policy_routes",
        order=63,
        domain="routing",
        handler=extract_policy_routes,
        projections=(
            TypedSourceSpec(
                "router policy",
                ("routing", "policy_routes"),
                object_field="seq_num",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=208,
            ),
            TypedSourceSpec(
                "router policy6",
                ("routing", "policy_routes"),
                object_field="seq_num",
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=209,
            ),
        ),
        invocations=(("router policy", "ipv4"), ("router policy6", "ipv6")),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.prefix_lists",
        order=64,
        domain="routing",
        handler=extract_prefix_lists,
        projections=(
            TypedSourceSpec(
                "router prefix-list",
                ("routing", "prefix_lists"),
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=210,
            ),
            TypedSourceSpec(
                "router prefix-list rule",
                ("routing", "prefix_lists"),
                nested_fields=("rules",),
                parent_fields=("name",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=211,
            ),
            TypedSourceSpec(
                "router prefix-list6",
                ("routing", "prefix_lists"),
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=212,
            ),
            TypedSourceSpec(
                "router prefix-list6 rule",
                ("routing", "prefix_lists"),
                nested_fields=("rules",),
                parent_fields=("name",),
                object_field="id",
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=213,
            ),
        ),
        invocations=(("router prefix-list", "ipv4"), ("router prefix-list6", "ipv6")),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.route_maps",
        order=65,
        domain="routing",
        handler=extract_route_maps,
        projections=(
            TypedSourceSpec("router route-map", ("routing", "route_maps"), inventory_order=214),
            TypedSourceSpec(
                "router route-map rule",
                ("routing", "route_maps"),
                nested_fields=("rules",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=215,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.as_path_lists",
        order=66,
        domain="routing",
        handler=extract_as_path_lists,
        projections=(
            TypedSourceSpec("router aspath-list", ("routing", "as_path_lists"), inventory_order=216),
            TypedSourceSpec(
                "router aspath-list rule",
                ("routing", "as_path_lists"),
                nested_fields=("rules",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=217,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.community_lists",
        order=67,
        domain="routing",
        handler=extract_community_lists,
        projections=(
            TypedSourceSpec("router community-list", ("routing", "community_lists"), inventory_order=218),
            TypedSourceSpec(
                "router community-list rule",
                ("routing", "community_lists"),
                nested_fields=("rules",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=219,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.router_multicast_settings",
        order=68,
        domain="routing",
        handler=extract_router_multicast_settings,
        projections=(
            TypedSourceSpec(
                "router multicast", ("routing", "router_multicast"), object_field=None, inventory_order=220
            ),
            TypedSourceSpec(
                "router multicast interface",
                ("routing", "router_multicast"),
                nested_fields=("interfaces",),
                inventory_order=224,
            ),
        ),
        extended=True,
    ),
    ExtractionBinding(
        binding_id="routing.static_routes",
        order=127,
        domain="routing",
        handler=extract_static_routes,
        projections=(
            TypedSourceSpec(
                "router static",
                ("routing", "static_routes"),
                object_field="seq_num",
                filter_field="address_family",
                filter_value="ipv4",
                inventory_order=126,
            ),
            TypedSourceSpec(
                "router static6",
                ("routing", "static_routes"),
                object_field="seq_num",
                filter_field="address_family",
                filter_value="ipv6",
                inventory_order=127,
            ),
        ),
    ),
    ExtractionBinding(
        binding_id="routing.router_access_lists",
        order=128,
        domain="routing",
        handler=extract_router_access_lists,
        projections=(
            TypedSourceSpec("router access-list", ("routing", "router_access_lists"), inventory_order=100),
            TypedSourceSpec(
                "router access-list rule",
                ("routing", "router_access_lists"),
                nested_fields=("rules",),
                parent_fields=("name",),
                object_field="id",
                inventory_order=101,
            ),
        ),
    ),
)
