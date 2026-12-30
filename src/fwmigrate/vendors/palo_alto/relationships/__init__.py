"""Unified, scope-aware Palo Alto PAN-OS relationship layer."""

from __future__ import annotations

from .associations import InterfaceManagementAccess, address_interface_associations
from .builder import build_relationship_result
from .dependencies import (
    PANDependencyGraph,
    build_dependency_graph,
    dependency_closure,
    detect_dependency_cycles,
    forward_dependencies,
    impact_analysis,
)
from .models import (
    PANIndexedObject,
    PANReferenceResolution,
    PANRelationshipIssue,
    PANRelationshipResult,
    PANShadowedObject,
    ReferenceClassification,
    ResolutionStatus,
    pan_relationship_object_id,
    scope_identity_label,
)
from .ordering import (
    PANPolicyOrderEntry,
    build_nat_order,
    build_policy_order,
    effective_order_index,
    reported_effective_order,
    rule_positions,
)
from .references import ReferenceIndex, build_reference_index, resolve_references
from .scopes import (
    PANDeviceGroupHierarchy,
    assigned_device_group_identity,
    build_scope_hierarchy,
    device_group_chain,
    is_inheritable_scope,
    scope_device_identity,
    visible_scopes,
)
from .topology import (
    PANInterfaceTopologyEntry,
    PANTopologyRelationship,
    build_interface_topology,
    build_topology_relationships,
    pan_topology_object_id,
)

__all__ = [
    "InterfaceManagementAccess",
    "PANDependencyGraph",
    "PANDeviceGroupHierarchy",
    "PANIndexedObject",
    "PANInterfaceTopologyEntry",
    "PANPolicyOrderEntry",
    "PANReferenceResolution",
    "PANRelationshipIssue",
    "PANRelationshipResult",
    "PANShadowedObject",
    "PANTopologyRelationship",
    "ReferenceClassification",
    "ReferenceIndex",
    "ResolutionStatus",
    "address_interface_associations",
    "assigned_device_group_identity",
    "build_dependency_graph",
    "build_interface_topology",
    "build_nat_order",
    "build_policy_order",
    "build_reference_index",
    "build_relationship_result",
    "build_scope_hierarchy",
    "build_topology_relationships",
    "dependency_closure",
    "detect_dependency_cycles",
    "device_group_chain",
    "effective_order_index",
    "forward_dependencies",
    "impact_analysis",
    "is_inheritable_scope",
    "pan_relationship_object_id",
    "pan_topology_object_id",
    "reported_effective_order",
    "resolve_references",
    "rule_positions",
    "scope_device_identity",
    "scope_identity_label",
    "visible_scopes",
]
