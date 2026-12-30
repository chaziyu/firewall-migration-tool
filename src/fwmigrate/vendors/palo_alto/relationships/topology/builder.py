"""Orchestration for PAN-OS topology relationships and interface display forest."""

from __future__ import annotations

from collections import defaultdict

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..models import scope_identity_label
from .interfaces import build_base_interface_topology, collect_interface_domain_edges
from .models import PANInterfaceTopologyEntry, PANTopologyRelationship
from .routing import collect_routing_edges
from .sdwan import collect_sdwan_edges
from .vpn import collect_vpn_edges
from .zones import collect_zone_edges


def _candidate_lookup(config: PANOSConfig, reference_index):
    typed_objects = {
        "interface": (*config.network.interfaces, *config.network.interface_units),
        "ike-gateway": tuple(config.vpn.ike_gateways),
        "globalprotect-gateway": tuple(config.vpn.globalprotect_gateways),
        "sdwan-interface-profile": tuple(config.network.sdwan_interface_profiles),
    }

    def candidates(family: str, name: str, owner) -> tuple[object, ...]:
        if reference_index is not None:
            indexed = (
                reference_index.interface_candidates(name, getattr(owner, "scope", None))
                if family == "interface"
                else reference_index.candidates(family, name, getattr(owner, "scope", None))
            )
            source_objects = typed_objects.get(family, ())
            return tuple(
                source
                for candidate in indexed
                for source in source_objects
                if source.name == candidate.name
                and source.source_path == candidate.source_path
                and scope_identity_label(source.scope) == scope_identity_label(candidate.scope)
            )
        owner_scope = scope_identity_label(getattr(owner, "scope", None))
        source_objects = typed_objects.get(family, ()) if family in {"interface", "ike-gateway"} else ()
        return tuple(
            item for item in source_objects if item.name == name and scope_identity_label(item.scope) == owner_scope
        )

    return candidates


def build_topology_relationships(
    config: PANOSConfig,
    reference_index=None,
) -> tuple[tuple[PANInterfaceTopologyEntry, ...], tuple[PANTopologyRelationship, ...]]:
    """Build scope-aware relationships and the interface display forest."""
    interfaces, base_edges = build_base_interface_topology(config)
    edges = list(base_edges)
    candidates = _candidate_lookup(config, reference_index)

    collect_vpn_edges(config, candidates, edges)
    collect_interface_domain_edges(config, candidates, edges)
    collect_zone_edges(config, candidates, edges)
    collect_routing_edges(config, candidates, edges)
    collect_sdwan_edges(config, candidates, edges)

    by_interface: dict[tuple[str, str], list[str]] = defaultdict(list)
    for edge in edges:
        if edge.relation_type == "ipsec-tunnel-interface" and edge.status == "RESOLVED" and edge.target_id:
            by_interface[(edge.target_scope or "", edge.target_name)].append(edge.source_name)
    interfaces = tuple(
        entry.__class__(
            **{
                **{field: getattr(entry, field) for field in entry.__dataclass_fields__},
                "attached_tunnels": tuple(dict.fromkeys(by_interface.get((entry.scope, entry.interface), ()))),
            }
        )
        for entry in interfaces
    )
    return interfaces, tuple(edges)


def build_interface_topology(config: PANOSConfig) -> tuple[PANInterfaceTopologyEntry, ...]:
    """Return the interface topology projection only."""
    return build_topology_relationships(config)[0]


__all__ = ["build_interface_topology", "build_topology_relationships"]
