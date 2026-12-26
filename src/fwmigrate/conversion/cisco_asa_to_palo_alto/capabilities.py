"""Authoritative supported scope capabilities for Cisco ASA -> PAN-OS 11.1."""

from __future__ import annotations

from ..contracts import ConversionCapability

FULL = frozenset({"full"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})

CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability("addresses", "network_objects", "ASA network objects and groups", handler="converter", cache_boundary="object", scopes=FULL_ADDR, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="Network Objects"),
    ConversionCapability("services", "service_objects", "ASA service objects and groups", handler="converter", cache_boundary="object", scopes=FULL_SVC, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="Service Objects"),
    ConversionCapability("interfaces", "interfaces", "Routed ASA interfaces mapped to PAN-OS interfaces/zones", required_mappings=("interface_map", "zone_map"), handler="converter", cache_boundary="family", scopes=FULL, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="Interfaces & Zones"),
    ConversionCapability("routing", "static_routes", "Static routes within selected ASA context", handler="converter", dependencies=("interfaces",), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="Static Routes"),
    ConversionCapability("nat", "nat_rules", "ASA NAT rules reconciled Pre-NAT/Post-NAT for PAN-OS", handler="converter", dependencies=("addresses", "services", "interfaces"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="NAT Rules"),
    ConversionCapability("policies", "access_lists", "Ordered ASA ACL policies for PAN-OS", handler="converter", dependencies=("addresses", "services", "interfaces", "nat"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("source_context", "target_vsys", "virtual_router"), display_name="Access Policies"),
)

__all__ = ["CAPABILITIES"]
