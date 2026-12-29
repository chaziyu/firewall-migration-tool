"""Cisco FTD derived view models."""

from __future__ import annotations

from dataclasses import dataclass, field as dataclass_field
from typing import Any

from ..fmc.resolution.device_scope import DeviceScopeResolution
from ..fmc.resolution.nat_ordering import NATOrderingResolution
from ..fmc.resolution.object_overrides import ObjectOverrideResolution
from ..fmc.resolution.policy_inheritance import ACPInheritanceResolution
from ..relationships.interface_topology import FTDInterfaceTopology
from ..relationships.references import FTDReferenceIssue
from ..transform.routes import NormalizedFTDRoute
from .snapshot_graph import SnapshotGroupGraph



@dataclass(frozen=True)
class FTDDerivedViews:
    resolved_references: tuple[dict[str, str | None], ...] = ()
    zone_interfaces: dict[str, tuple[str, ...]] = dataclass_field(default_factory=dict)
    acp_relationships: tuple[dict[str, Any], ...] = ()
    policy_relationships: tuple[dict[str, Any], ...] = ()
    nat_relationships: tuple[dict[str, Any], ...] = ()
    unresolved_references: tuple[FTDReferenceIssue, ...] = ()
    source_plane_completeness: dict[str, str] = dataclass_field(default_factory=dict)
    identity_relationships: tuple[dict[str, Any], ...] = ()
    vpn_relationships: tuple[dict[str, Any], ...] = ()
    ra_vpn_relationships: tuple[dict[str, Any], ...] = ()
    intrusion_relationships: tuple[dict[str, Any], ...] = ()
    inspection_relationships: tuple[dict[str, Any], ...] = ()
    interface_topology: FTDInterfaceTopology = dataclass_field(default_factory=FTDInterfaceTopology)
    normalized_routes: tuple[NormalizedFTDRoute, ...] = ()
    device_scope: DeviceScopeResolution | None = None
    object_overrides: ObjectOverrideResolution | None = None
    acp_inheritance: ACPInheritanceResolution | None = None
    nat_ordering: NATOrderingResolution | None = None
    archived_vpn_rows: tuple[dict[str, Any], ...] = ()
    acl_evidence: dict[int, dict[str, Any]] = dataclass_field(default_factory=dict)
    acl_bindings: tuple[dict[str, Any], ...] = ()
    policy_map_evidence: dict[int, dict[str, Any]] = dataclass_field(default_factory=dict)
    fqdn_evidence: dict[tuple[str, str], str] = dataclass_field(default_factory=dict)
    fqdn_candidates: dict[tuple[str, str], dict[str, Any]] = dataclass_field(default_factory=dict)
    backup_reference_index: dict[tuple[str, str], tuple[int, ...]] = dataclass_field(default_factory=dict)
    snapshot_group_graph: SnapshotGroupGraph = dataclass_field(default_factory=SnapshotGroupGraph)
    url_group_graph: dict[int, dict] = dataclass_field(default_factory=dict)
    route_evidence: dict[str, dict] = dataclass_field(default_factory=dict)
    nat_evidence: dict[str, dict] = dataclass_field(default_factory=dict)

