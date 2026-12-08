"""Pair-local planning, decision, and conversion result models for Cisco ASA -> Palo Alto PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import hashlib
import json
from typing import Any


class PlanningStatus(str, Enum):
    SUPPORTED = "supported"
    UNSUPPORTED = "unsupported"
    AMBIGUOUS = "ambiguous"
    MANUAL_REQUIRED = "manual_required"


class TargetAction(str, Enum):
    CREATE = "create"
    REUSE = "reuse"
    CONFIGURE = "configure"
    NONE = "none"


class ValidationStatus(str, Enum):
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    CONFLICT = "conflict"
    BLOCKED = "blocked"
    DEPENDENCY_BLOCKED = "dependency_blocked"
    SEMANTIC_BLOCKED = "semantic_blocked"


def stable_digest(payload: Any) -> str:
    def _default(value: Any) -> Any:
        if isinstance(value, Enum):
            return value.value
        if hasattr(value, "to_dict"):
            return value.to_dict()
        if isinstance(value, (set, frozenset)):
            return sorted(str(item) for item in value)
        return str(value)

    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=_default,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def stable_id(prefix: str, *parts: Any, length: int = 12) -> str:
    return f"{prefix}-{stable_digest(list(parts))[:length]}"


@dataclass(frozen=True, slots=True)
class PlannedItem:
    """Single deterministic PAN-OS 11.1 configuration intent."""

    item_id: str
    family: str
    section: str
    source_references: tuple[str, ...]
    source_context: str | None
    target_name: str | None
    target_vsys: str
    set_paths: tuple[tuple[str, ...], ...] = ()
    canonical_fields: tuple[tuple[str, Any], ...] = ()
    planning_status: PlanningStatus = PlanningStatus.SUPPORTED
    target_action: TargetAction = TargetAction.CREATE
    validation_status: ValidationStatus = ValidationStatus.UNVERIFIED
    dependencies: tuple[str, ...] = ()
    semantic_dependencies: tuple[str, ...] = ()
    decision_codes: tuple[str, ...] = ()
    reasons: tuple[str, ...] = ()
    shared_scope: bool = False
    source_order: int | None = None
    metadata: tuple[tuple[str, Any], ...] = ()

    @property
    def is_deployable_action(self) -> bool:
        return (
            self.planning_status is PlanningStatus.SUPPORTED
            and self.target_action in {TargetAction.CREATE, TargetAction.CONFIGURE}
            and self.validation_status is ValidationStatus.VERIFIED
        )

    @property
    def is_candidate_renderable(self) -> bool:
        return (
            self.planning_status is PlanningStatus.SUPPORTED
            and self.target_action in {TargetAction.CREATE, TargetAction.CONFIGURE}
            and self.validation_status not in {
                ValidationStatus.BLOCKED,
                ValidationStatus.CONFLICT,
                ValidationStatus.DEPENDENCY_BLOCKED,
                ValidationStatus.SEMANTIC_BLOCKED,
            }
        )

    def fields_dict(self) -> dict[str, Any]:
        return dict(self.canonical_fields)

    def metadata_dict(self) -> dict[str, Any]:
        return dict(self.metadata)

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "family": self.family,
            "section": self.section,
            "source_references": list(self.source_references),
            "source_context": self.source_context,
            "target_name": self.target_name,
            "target_vsys": self.target_vsys,
            "set_paths": [list(p) for p in self.set_paths],
            "canonical_fields": dict(self.canonical_fields),
            "planning_status": self.planning_status.value,
            "target_action": self.target_action.value,
            "validation_status": self.validation_status.value,
            "dependencies": list(self.dependencies),
            "semantic_dependencies": list(self.semantic_dependencies),
            "decision_codes": list(self.decision_codes),
            "reasons": list(self.reasons),
            "shared_scope": self.shared_scope,
            "source_order": self.source_order,
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True, slots=True)
class MigrationDecision:
    decision_id: str
    code: str
    severity: str
    source_context: str | None
    source_reference: str
    affected_items: tuple[str, ...] = ()
    reason: str = ""
    required_action: str = ""
    evidence: tuple[str, ...] = ()
    resolved: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class SourceScopeSelection:
    mode: str
    firewall_mode: str
    selected_context: str | None
    available_contexts: tuple[str, ...] = ()
    allocated_interfaces: tuple[str, ...] = ()
    issues: tuple[str, ...] = ()
    blocked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "firewall_mode": self.firewall_mode,
            "selected_context": self.selected_context,
            "available_contexts": list(self.available_contexts),
            "allocated_interfaces": list(self.allocated_interfaces),
            "issues": list(self.issues),
            "blocked": self.blocked,
        }


@dataclass(frozen=True, slots=True)
class ASAPAMigrationPlan:
    source_vendor: str = "cisco_asa"
    target_vendor: str = "palo_alto"
    target_version: str = "11.1"
    target_vsys: str = "vsys1"
    virtual_router: str = "default"
    scope: SourceScopeSelection | None = None
    items: tuple[PlannedItem, ...] = ()
    decisions: tuple[MigrationDecision, ...] = ()
    findings: tuple[str, ...] = ()
    object_mapping: tuple[tuple[str, str], ...] = ()
    egress_proofs: tuple[dict[str, Any], ...] = ()
    nat_precedence: tuple[dict[str, Any], ...] = ()
    translation_index: tuple[dict[str, Any], ...] = ()
    reconciliation_notes: tuple[str, ...] = ()
    target_requirements: dict[str, Any] = field(default_factory=dict)
    deployment_ready: bool = False
    deployment_blockers: tuple[str, ...] = ()
    plan_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_vendor": self.source_vendor,
            "target_vendor": self.target_vendor,
            "target_version": self.target_version,
            "target_vsys": self.target_vsys,
            "virtual_router": self.virtual_router,
            "scope": self.scope.to_dict() if self.scope else None,
            "items": [item.to_dict() for item in self.items],
            "decisions": [d.to_dict() for d in self.decisions],
            "findings": list(self.findings),
            "object_mapping": dict(self.object_mapping),
            "egress_proofs": list(self.egress_proofs),
            "nat_precedence": list(self.nat_precedence),
            "translation_index": list(self.translation_index),
            "reconciliation_notes": list(self.reconciliation_notes),
            "target_requirements": dict(self.target_requirements),
            "deployment_ready": self.deployment_ready,
            "deployment_blockers": list(self.deployment_blockers),
            "plan_digest": self.plan_digest,
        }


@dataclass(frozen=True, slots=True)
class ASAPAConversionResult:
    plan: ASAPAMigrationPlan
    candidate_commands: tuple[str, ...]
    deployable_commands: tuple[str, ...]
    migration_report: dict[str, Any]
    validation_report: dict[str, Any]
    coverage_report: dict[str, Any]
    deployment_manifest: dict[str, Any]
    candidate_sha256: str
    deployable_sha256: str | None

    @property
    def candidate_text(self) -> str:
        return "\n".join(self.candidate_commands)

    @property
    def deployable_text(self) -> str | None:
        if not self.deployable_commands:
            return None
        return "\n".join(self.deployable_commands)
