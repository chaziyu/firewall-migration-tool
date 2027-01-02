"""Single-pass orchestrator constructing PANRelationshipResult for an analysis session."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .associations import InterfaceManagementAccess, address_interface_associations
from .dependencies import build_dependency_graph
from .models import PANRelationshipIssue, PANRelationshipResult
from .ordering import build_nat_order, build_policy_order
from .references import build_reference_index, resolve_references
from .scopes import build_scope_hierarchy
from .topology import build_topology_relationships


def build_relationship_result(
    config: PANOSConfig,
    *,
    include_dependency_graph: bool = True,
) -> PANRelationshipResult:
    """Build the unified, immutable PANRelationshipResult once per analysis session."""
    hierarchy = build_scope_hierarchy(config.scopes, config.panorama.scopes)
    index = build_reference_index(config, hierarchy=hierarchy)
    resolutions, shadowing = resolve_references(config, index)
    topology, topology_relationships = build_topology_relationships(config, index)
    policy_order = build_policy_order(config, hierarchy)
    nat_order = build_nat_order(config, hierarchy)
    dependency_graph = build_dependency_graph(resolutions, index) if include_dependency_graph else None

    scopes = {pan_scope_identity(scope): scope for scope in config.scopes}
    relationship_issues = [PANRelationshipIssue("scope", message) for message in hierarchy.issues]
    for item in topology:
        scope = scopes.get(item.scope)
        for message in item.issues:
            is_missing_import = message == "import of missing interface"
            relationship_issues.append(
                PANRelationshipIssue(
                    "interface-import" if is_missing_import else "interface-topology",
                    "imported interface was not found in device network configuration"
                    if is_missing_import
                    else message,
                    item.interface,
                    scope,
                    scope if is_missing_import else None,
                    "interfaces" if is_missing_import else None,
                )
            )

    return PANRelationshipResult(
        scope_hierarchy=hierarchy,
        reference_index=index,
        reference_resolutions=resolutions,
        shadowing=shadowing,
        dependency_graph=dependency_graph,
        interface_topology=topology,
        topology_relationships=topology_relationships,
        policy_order=policy_order,
        nat_order=nat_order,
        address_interfaces=address_interface_associations(config),
        management_access=InterfaceManagementAccess(config.network.management_profiles),
        relationship_issues=tuple(relationship_issues),
    )


__all__ = ["build_relationship_result"]
