"""PAN-OS routing domain section specifications."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.routing.logical_router import PANLogicalRouter
from fwmigrate.vendors.palo_alto.model.routing.policy_based_forwarding import PANPolicyBasedForwardingRule
from fwmigrate.vendors.palo_alto.model.routing.virtual_router import PANVirtualRouter

from ..registry import section_spec
from .pbf import extract_pbf_rule
from .router import extract_routing

SECTIONS = (
    section_spec(
        "virtual_router",
        (("virtual-router", "entry"),),
        "routing.virtual_routers",
        model_type=PANVirtualRouter,
        members=("interface",),
        nested=(
            "routing-table", "protocol", "bgp", "ospf", "ospfv3", "rip",
            "redistribution-profile", "ecmp", "admin-dists",
        ),
        field_map={
            "interface": "interfaces", "bgp": "bgp", "ospf": "ospf", "ospfv3": "ospfv3",
            "rip": "rip", "redistribution-profile": "redistribution_profiles",
            "admin-dists": "admin_dists",
        },
        extractor=extract_routing,
    ),
    section_spec(
        "logical_router",
        (("logical-router", "entry"),),
        "routing.logical_routers",
        model_type=PANLogicalRouter,
        nested=("vrf",),
        field_map={"vrf": "vrfs"},
        extractor=extract_routing,
    ),
    section_spec(
        "pbf_rule",
        (("pbf", "rules", "entry"),),
        "routing.pbf_rules",
        model_type=PANPolicyBasedForwardingRule,
        members=("source", "destination", "source-user", "application", "service", "tag"),
        scalar=("schedule", "active-active-device-binding", "negate-source", "negate-destination", "disabled", "description"),
        nested=("from", "action", "enforce-symmetric-return"),
        field_map={
            "source-user": "source_user", "tag": "tags",
            "active-active-device-binding": "active_active_device_binding",
            "enforce-symmetric-return": "enforce_symmetric_return",
            "negate-source": "negate_source", "negate-destination": "negate_destination",
        },
        extractor=extract_pbf_rule,
    ),
)
