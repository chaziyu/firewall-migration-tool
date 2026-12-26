"""Authoritative supported scope capabilities for Check Point -> PAN-OS 11.1."""

from __future__ import annotations

from ..contracts import ConversionCapability

FULL = frozenset({"full"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})

CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability("addresses", "network_objects", "Check Point hosts, networks, ranges and groups", handler="planner", cache_boundary="object", scopes=FULL_ADDR, global_mapping_keys=("domain", "policy_package", "target_vsys", "virtual_router"), display_name="Network Objects"),
    ConversionCapability("services", "service_objects", "Check Point TCP/UDP/ICMP services and groups", handler="planner", cache_boundary="object", scopes=FULL_SVC, global_mapping_keys=("domain", "policy_package", "target_vsys", "virtual_router"), display_name="Service Objects"),
    ConversionCapability("policies", "access_layers", "Ordered Check Point access layer rules", required_mappings=("policy_package", "access_layer", "target_vsys"), handler="planner", dependencies=("addresses", "services"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("domain", "policy_package", "access_layer", "target_vsys", "virtual_router"), display_name="Access Policies"),
    ConversionCapability("nat", "nat_rules", "Check Point NAT rules for PAN-OS", handler="planner", dependencies=("addresses", "services"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("domain", "policy_package", "target_vsys", "virtual_router"), display_name="NAT Rules"),
)

__all__ = ["CAPABILITIES"]
