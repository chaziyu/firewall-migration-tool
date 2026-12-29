"""Cisco FTD derived views builder."""

from __future__ import annotations

from collections import Counter

from ..fmc.resolution.device_scope import resolve_device_scopes
from ..fmc.resolution.nat_ordering import resolve_nat_ordering
from ..fmc.resolution.object_overrides import resolve_object_overrides
from ..fmc.resolution.policy_inheritance import resolve_acp_inheritance
from ..model import CiscoFTDConfig
from ..relationships.interface_topology import build_ftd_interface_topology
from ..relationships.references import FTDReferenceIssue, FTDReferenceKind
from ..transform.routes import normalize_ftd_routes
from .models import FTDDerivedViews
from .snapshot_graph import build_snapshot_group_graph
from .url_graph import build_url_group_graph
from .route_evidence import build_route_evidence
from .nat_evidence import build_nat_evidence
from .reconciliation import (
    archived_vpn_rows, reconcile_acl_bindings, reconcile_acl_evidence, reconcile_fqdn_evidence,
    reconcile_policy_maps,
)
from .objects import build_registered_resolver, resolve_identity_and_group_references
from .policies import (
    build_acp_relationships,
    build_policy_relationships,
    resolve_policy_and_inspection,
)
from .topology import (
    build_nat_relationships,
    build_vpn_relationships,
    collect_nat_rules,
    evaluate_source_plane_completeness,
    resolve_nat_and_routing,
    resolve_vpn_and_dhcp,
    resolve_zone_interfaces,
)


def backup_reference_index(edges):
    """Index resolved references by the target's archived context and ID."""
    reverse = {}
    for index, edge in enumerate(edges):
        if edge.get("target_id") and edge.get("target_source_context"):
            reverse.setdefault((edge["target_source_context"], edge["target_id"]), []).append(index)
    return {key: tuple(indices) for key, indices in reverse.items()}


def build_ftd_derived_views(config: CiscoFTDConfig) -> FTDDerivedViews:
    resolver = build_registered_resolver(config)
    resolve_identity_and_group_references(resolver, config)
    acp_rules, inspection_relationships, intrusion_relationships = resolve_policy_and_inspection(resolver, config)
    nat_rules = collect_nat_rules(config)
    resolve_nat_and_routing(resolver, config, nat_rules)
    ra_vpn_relationships = resolve_vpn_and_dhcp(resolver, config)
    zone_interfaces = resolve_zone_interfaces(resolver, config)
    expected = evaluate_source_plane_completeness(config, acp_rules, nat_rules)

    if config.source_plane == "fmc-backup":
        rule_ids = Counter(rule.source_id for rule in acp_rules if rule.source_id)
        for edge in resolver.resolved:
            if edge.get("owner_section") == "policies" and rule_ids[edge.get("owner_id")] != 1:
                edge.pop("owner_section", None)

    device_scope = resolve_device_scopes(config) if config.source_plane == "fmc-rest-bundle" else None
    object_overrides = resolve_object_overrides(config, device_scope) if config.source_plane == "fmc-rest-bundle" else None
    acp_inheritance = resolve_acp_inheritance(config, device_scope) if config.source_plane == "fmc-rest-bundle" else None
    nat_ordering = resolve_nat_ordering(config, device_scope) if config.source_plane == "fmc-rest-bundle" else None

    fqdn_candidates = {}
    fqdn_evidence = reconcile_fqdn_evidence(config, fqdn_candidates) if config.source_plane == "fmc-backup" else {}
    return FTDDerivedViews(
        snapshot_group_graph=build_snapshot_group_graph(config.snapshot_inventory),
        url_group_graph=build_url_group_graph(config, resolver),
        route_evidence=build_route_evidence(config),
        nat_evidence=build_nat_evidence(config),
        acl_evidence=reconcile_acl_evidence(config) if config.source_plane == "fmc-backup" else {},
        acl_bindings=reconcile_acl_bindings(config) if config.source_plane == "fmc-backup" else (),
        policy_map_evidence=reconcile_policy_maps(config) if config.source_plane == "fmc-backup" else {},
        fqdn_evidence=fqdn_evidence,
        fqdn_candidates=fqdn_candidates,
        archived_vpn_rows=archived_vpn_rows(config) if config.source_plane == "fmc-backup" else (),
        backup_reference_index=backup_reference_index(resolver.resolved) if config.source_plane == "fmc-backup" else {},
        interface_topology=build_ftd_interface_topology(
            [*config.interfaces, *config.source_interfaces], partial=config.source_plane == "fmc-backup"),
        normalized_routes=normalize_ftd_routes([*config.routes, *config.static_routes], config.network_addresses),
        resolved_references=tuple(resolver.resolved),
        zone_interfaces=zone_interfaces,
        acp_relationships=build_acp_relationships(acp_rules),
        policy_relationships=build_policy_relationships(config),
        nat_relationships=build_nat_relationships(nat_rules),
        unresolved_references=tuple(resolver.issues),
        source_plane_completeness=expected,
        identity_relationships=tuple(resolver.identity_relationships),
        vpn_relationships=build_vpn_relationships(config),
        ra_vpn_relationships=tuple(ra_vpn_relationships),
        intrusion_relationships=tuple(intrusion_relationships),
        inspection_relationships=tuple(inspection_relationships),
        device_scope=device_scope,
        object_overrides=object_overrides,
        acp_inheritance=acp_inheritance,
        nat_ordering=nat_ordering,
    )


__all__ = ["FTDDerivedViews", "FTDReferenceIssue", "FTDReferenceKind", "build_ftd_derived_views"]
