"""Canonical Palo Alto relationship contracts, identity helpers, and result models."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any, Literal

from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from ..identity import source_identity

ResolutionStatus = Literal["RESOLVED", "UNRESOLVED", "AMBIGUOUS", "SOURCE_ONLY"]

ReferenceClassification = Literal[
    "configured-object",
    "source-only-object",
    "predefined-object",
    "literal",
    "special-value",
    "unresolved",
    "ambiguous",
    "unscoped",
]


def pan_relationship_object_id(family: str, item: Any) -> str:
    """Return the canonical PAN-OS relationship node identifier for a source object."""
    return "panos:" + json.dumps([family, *source_identity(item)], ensure_ascii=False, separators=(",", ":"))


def scope_identity_label(scope: PANSourceScope | None) -> str:
    """Return a stable string label for an optional source scope."""
    return pan_scope_identity(scope) if scope is not None else "<unscoped>"


@dataclass(frozen=True, slots=True)
class PANIndexedObject:
    family: str
    name: str
    scope: PANSourceScope | None
    source_path: str
    source_record_id: int | None = None
    typed: bool = True
    model: Any = field(default=None, repr=False, compare=False)


@dataclass(frozen=True, slots=True)
class PANReferenceResolution:
    status: ResolutionStatus
    owner_name: str | None
    owner_field: str
    reference_name: str
    expected_family: str
    source_scope: PANSourceScope | None
    resolved_target_scope: PANSourceScope | None = None
    target_source_path: str | None = None
    resolution_reason: str = ""
    owner_family: str | None = None
    owner_source_path: str | None = None
    owner_identity: tuple = ()
    classification: ReferenceClassification = "configured-object"
    owner_source_record_id: int | None = None
    target_source_record_id: int | None = None
    reason_code: str | None = None


@dataclass(frozen=True, slots=True)
class PANShadowedObject:
    family: str
    name: str
    visible_from: str
    candidates: tuple[PANIndexedObject, ...]
    selection: str


@dataclass(frozen=True, slots=True)
class PANRelationshipIssue:
    category: str
    message: str
    source_name: str | None = None
    source_scope: PANSourceScope | None = None
    related_scope: PANSourceScope | None = None
    field: str | None = None


@dataclass(frozen=True, slots=True)
class PANRelationshipResult:
    """Immutable unified result produced once per PAN-OS analysis session."""

    scope_hierarchy: Any
    reference_index: Any
    reference_resolutions: tuple[PANReferenceResolution, ...] = ()
    shadowing: tuple[PANShadowedObject, ...] = ()
    dependency_graph: Any = None
    interface_topology: tuple[Any, ...] = ()
    topology_relationships: tuple[Any, ...] = ()
    policy_order: tuple[Any, ...] = ()
    nat_order: tuple[Any, ...] = ()
    address_interfaces: dict[tuple, tuple[str, ...]] | None = None
    management_access: Any = None
    relationship_issues: tuple[PANRelationshipIssue, ...] = ()


__all__ = [
    "PANIndexedObject",
    "PANReferenceResolution",
    "PANRelationshipIssue",
    "PANRelationshipResult",
    "PANShadowedObject",
    "ReferenceClassification",
    "ResolutionStatus",
    "pan_relationship_object_id",
    "scope_identity_label",
]
