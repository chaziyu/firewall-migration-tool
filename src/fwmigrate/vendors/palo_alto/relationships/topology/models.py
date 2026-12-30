"""PAN-OS topology data models and canonical node identity helpers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

from ..models import (
    PANRelationshipIssue,
    pan_relationship_object_id,
    scope_identity_label,
)

TopologyStatus = Literal["RESOLVED", "UNRESOLVED", "AMBIGUOUS", "SOURCE_ONLY", "CYCLE", "UNSUPPORTED"]


def pan_topology_object_id(family: str, item) -> str:
    """Return the canonical PAN-OS topology node identifier for a source object."""
    return pan_relationship_object_id(family, item)


def make_reference_edge(
    source,
    source_family: str,
    target_name: str,
    field: str,
    relation: str,
    target_family: str,
    candidates: tuple[object, ...],
) -> PANTopologyRelationship:
    """Construct a topology relationship edge from resolved candidates."""
    source_id = pan_topology_object_id(source_family, source)
    source_scope = scope_identity_label(getattr(source, "scope", None))
    source_name = getattr(source, "name", None) or (target_name if source_family == "interface-import" else "")
    target = candidates[0] if len(candidates) == 1 else None
    status: TopologyStatus = (
        "RESOLVED"
        if target
        else "AMBIGUOUS"
        if len(candidates) > 1
        else "UNRESOLVED"
        if source_scope != "<unscoped>"
        else "SOURCE_ONLY"
    )
    return PANTopologyRelationship(
        source_id,
        pan_topology_object_id(target_family, target) if target else None,
        source_family,
        target_family,
        source_name,
        target_name,
        relation,
        status,
        source_scope,
        scope_identity_label(getattr(target, "scope", None)) if target else None,
        source.source_path,
        getattr(target, "source_path", None) if target else None,
        field,
        "one visible source-scope candidate"
        if target
        else "no visible candidate"
        if not candidates
        else "multiple visible candidates",
    )


@dataclass(frozen=True, slots=True)
class PANTopologyRelationship:
    """A configured relationship, independent of the chosen display tree."""

    source_id: str
    target_id: str | None
    source_kind: str
    target_kind: str
    source_name: str
    target_name: str
    relation_type: str
    status: TopologyStatus
    source_scope: str
    target_scope: str | None
    source_path: str
    target_path: str | None
    field: str
    reason: str = ""


@dataclass(frozen=True, slots=True)
class PANInterfaceTopologyEntry:
    interface: str
    scope: str
    units: tuple[str, ...] = ()
    imported_vsys: tuple[str, ...] = ()
    zones: tuple[str, ...] = ()
    virtual_routers: tuple[str, ...] = ()
    issues: tuple[str, ...] = ()
    kind: str = "logical"
    parent: str | None = None
    path: tuple[str, ...] = ()
    aggregate: str | None = None
    physical_interfaces: tuple[str, ...] = ()
    attached_tunnels: tuple[str, ...] = ()
    ipv4_addresses: tuple[str, ...] = ()
    ipv6_addresses: tuple[str, ...] = ()
    link_state: str | None = None
    parent_link_state: str | None = None
    management_profile: str | None = None
    topology_id: str = ""
    topology_parent_id: str | None = None
    topology_child_count: int = 0
    topology_depth: int = 0
    parent_relation: str | None = None
    declared_aggregate: str | None = None
    aggregate_members: tuple[str, ...] = ()
    source_path: str = ""
    source_identity: tuple = ()
    object_family: str = "interface"


__all__ = [
    "PANInterfaceTopologyEntry",
    "PANRelationshipIssue",
    "PANTopologyRelationship",
    "TopologyStatus",
    "make_reference_edge",
    "pan_topology_object_id",
]
