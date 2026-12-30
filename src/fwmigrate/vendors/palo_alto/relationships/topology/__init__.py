"""PAN-OS domain-split topology package."""

from __future__ import annotations

from .builder import build_interface_topology, build_topology_relationships
from .models import (
    PANInterfaceTopologyEntry,
    PANRelationshipIssue,
    PANTopologyRelationship,
    pan_topology_object_id,
)

__all__ = [
    "PANInterfaceTopologyEntry",
    "PANRelationshipIssue",
    "PANTopologyRelationship",
    "build_interface_topology",
    "build_topology_relationships",
    "pan_topology_object_id",
]
