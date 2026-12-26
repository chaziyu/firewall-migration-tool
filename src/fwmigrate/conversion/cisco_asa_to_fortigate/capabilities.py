"""Authoritative supported scope capabilities for Cisco ASA -> FortiGate 7.4.6."""

from __future__ import annotations

from ..contracts import ConversionCapability

FULL = frozenset({"full"})
FULL_OBJ = frozenset({"full", "objects"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})

CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability("addresses", "network_objects", "ASA network objects and groups", handler="converter", cache_boundary="object", scopes=FULL_ADDR, global_mapping_keys=("source_context", "target_vdom"), display_name="Network Objects"),
    ConversionCapability("services", "service_objects", "ASA service objects and groups", handler="converter", cache_boundary="object", scopes=FULL_SVC, global_mapping_keys=("source_context", "target_vdom"), display_name="Service Objects"),
    ConversionCapability("interfaces", "interfaces", "Routed ASA interfaces mapped to FortiGate VDOM", required_mappings=("interface_map",), handler="converter", cache_boundary="family", scopes=FULL, global_mapping_keys=("source_context", "target_vdom"), display_name="Interfaces"),
    ConversionCapability("routing", "static_routes", "Static routes within selected ASA context", handler="converter", dependencies=("interfaces",), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("source_context", "target_vdom"), display_name="Static Routes"),
    ConversionCapability("nat", "nat_rules", "ASA NAT rules in FortiGate Central NAT mode", handler="converter", dependencies=("addresses", "services", "interfaces"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("source_context", "target_vdom"), display_name="NAT Rules"),
    ConversionCapability("policies", "access_lists", "Ordered ASA ACL policies with egress proofs", handler="converter", dependencies=("addresses", "services", "interfaces", "nat"), cache_boundary="atomic_group", scopes=FULL, global_mapping_keys=("source_context", "target_vdom"), display_name="Access Policies"),
)

__all__ = ["CAPABILITIES"]
