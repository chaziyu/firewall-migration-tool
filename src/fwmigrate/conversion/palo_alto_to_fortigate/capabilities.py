"""Authoritative supported scope capabilities for PAN-OS -> FortiGate 7.4.6."""

from __future__ import annotations

from ..contracts import ConversionCapability

FULL = frozenset({"full"})
FULL_OBJ = frozenset({"full", "objects"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})

CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability(
        family="addresses",
        display_name="Addresses & Address Groups",
        source_selector="addresses",
        eligibility="IPv4/IPv6 addresses and address groups within selected VSYS",
        required_mappings=(),
        handler="planner",
        dependencies=(),
        cache_boundary="object",
        scopes=FULL_ADDR,
        global_mapping_keys=("source_scope", "vdom"),
    ),
    ConversionCapability(
        family="services",
        display_name="Services & Service Groups",
        source_selector="services",
        eligibility="Custom TCP/UDP services and groups within selected VSYS",
        required_mappings=(),
        handler="planner",
        dependencies=(),
        cache_boundary="object",
        scopes=FULL_SVC,
        global_mapping_keys=("source_scope", "vdom"),
    ),
    ConversionCapability(
        family="schedules",
        display_name="Schedules",
        source_selector="schedules",
        eligibility="PAN-OS schedules within selected VSYS",
        required_mappings=(),
        handler="planner",
        dependencies=(),
        cache_boundary="object",
        scopes=FULL_OBJ,
        global_mapping_keys=("source_scope", "vdom"),
    ),
    ConversionCapability(
        family="interfaces",
        display_name="Interfaces & Zones",
        source_selector="interfaces",
        eligibility="Mapped L3/subinterface/tunnel interfaces and zones",
        required_mappings=("interface_map", "zone_map"),
        handler="planner",
        dependencies=(),
        cache_boundary="family",
        scopes=FULL,
        global_mapping_keys=("source_scope", "vdom"),
    ),
    ConversionCapability(
        family="routing",
        display_name="Static Routes",
        source_selector="static_routes",
        eligibility="Static routes referencing mapped interfaces",
        required_mappings=("interface_map",),
        handler="planner",
        dependencies=("interfaces",),
        cache_boundary="atomic_group",
        scopes=FULL,
        global_mapping_keys=("source_scope", "vdom"),
    ),
    ConversionCapability(
        family="nat",
        display_name="NAT Rules",
        source_selector="nat_rules",
        eligibility="Supported NAT rules in FortiGate Central NAT mode",
        required_mappings=("interface_map", "zone_map"),
        handler="planner",
        dependencies=("addresses", "services", "interfaces"),
        cache_boundary="atomic_group",
        scopes=FULL,
        global_mapping_keys=("source_scope", "vdom"),
    ),
    ConversionCapability(
        family="policies",
        display_name="Security Rules",
        source_selector="security_rules",
        eligibility="Ordered PAN-OS security rules within selected scope",
        required_mappings=("interface_map", "zone_map", "policy_settings"),
        handler="planner",
        dependencies=("addresses", "services", "schedules", "interfaces", "nat"),
        cache_boundary="atomic_group",
        scopes=FULL,
        global_mapping_keys=("source_scope", "vdom"),
    ),
)

__all__ = ["CAPABILITIES"]
