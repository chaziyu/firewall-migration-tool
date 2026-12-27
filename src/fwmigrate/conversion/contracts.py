"""Unified contracts for the executable, scope-aware offline conversion engine.

All six conversion pairs share these request, capability, unit, result, and
session contracts without introducing a vendor-neutral firewall IR.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Mapping, Protocol


VALID_SCOPES = frozenset({"full", "addresses", "services", "objects"})


class ConversionItemStatus(str, Enum):
    CONVERTED = "converted"
    NEEDS_INPUT = "needs_input"
    BLOCKED = "blocked"
    EXCLUDED = "excluded"


class ConversionStatus(str, Enum):
    READY = "ready"
    PARTIAL = "partial"
    NEEDS_INPUT = "needs_input"
    BLOCKED = "blocked"
    NO_CHANGES = "no_changes"


@dataclass(frozen=True, slots=True)
class RunContext:
    """Source and inputs shared by every capability in one conversion run."""

    analysis: Any
    config: Any
    derived: Any
    source_digest: str
    scope: str
    options: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ResolvedRun:
    """Pair-native resolved inputs and any additional effective cache dependencies."""

    native: Any
    unit_inputs: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class UnitContext(RunContext):
    """One semantic unit with its run's resolved inputs and isolated planner state."""

    family: str
    resolved: Any
    dependency_results: Mapping[str, UnitResult] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class UnitResult:
    """Actual cached L3 output for one converted object/family/atomic group."""

    family: str
    items: tuple[ConversionItem, ...] = ()
    commands: tuple[str, ...] = ()
    mappings: tuple[ConversionMappingField, ...] = ()
    diagnostics: tuple[ConversionDiagnostic, ...] = ()
    payload: Any = None  # Pair-native typed data passed downstream (never a vendor-neutral IR)
    report_fragment: dict[str, Any] = field(default_factory=dict)
    is_partial: bool = False
    generation: int = 0


UnitHandler = Callable[[UnitContext], UnitResult]


@dataclass(frozen=True, slots=True)
class ConversionCapability:
    """Authoritative, executable definition of one supported configuration family."""

    family: str
    eligibility: str
    handler: UnitHandler | None = None
    required_mappings: tuple[str, ...] = ()
    global_mapping_keys: tuple[str, ...] = ()
    dependencies: tuple[str, ...] = ()
    cache_boundary: str = "atomic_group"  # "object" | "family" | "atomic_group"
    scopes: frozenset[str] = frozenset({"full"})
    display_name: str = ""
    converter_version: str = "1"
    mapping_key_matcher: Callable[[str], bool] | None = None
    scope_identity_fn: Callable[[str], str] | None = None

    def applies_to_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def to_dict(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "display_name": self.display_name or self.family.replace("_", " ").title(),
            "eligibility": self.eligibility,
            "required_mappings": list(self.required_mappings),
            "dependencies": list(self.dependencies),
            "cache_boundary": self.cache_boundary,
            "scopes": sorted(self.scopes),
            "converter_version": self.converter_version,
        }


@dataclass(frozen=True, slots=True)
class ConversionMappingField:
    """Backend-authoritative mapping requirement returned to callers."""

    key: str
    label: str
    family: str = "general"
    value: Any = None
    required: bool = True
    choices: tuple[Any, ...] = ()
    status: str = "required"  # "resolved" | "required"
    reason: str | None = None
    source_scope: str | None = None
    source_name: str | None = None
    input_type: str = "text"  # "text" | "select" | "boolean" | "number"
    mapping_path: tuple[str, ...] = ()  # Nested option path; otherwise key is literal.
    provenance: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "family": self.family,
            "value": self.value,
            "required": self.required,
            "choices": list(self.choices),
            "status": self.status,
            "reason": self.reason,
            "source_scope": self.source_scope,
            "source_name": self.source_name,
            "input_type": self.input_type,
            "mapping_path": list(self.mapping_path),
            "provenance": self.provenance,
        }

    @classmethod
    def project(cls, *, value: Any = None, resolved: bool = False,
                provenance: str | None = None, **field: Any) -> ConversionMappingField:
        """Project one effective value without losing false or zero."""
        present = value is not None and value != ""
        return cls(**field, value=value if resolved else None,
                   status="resolved" if resolved and present else "required",
                   provenance=provenance)


@dataclass(frozen=True, slots=True)
class ConversionItem:
    """Normalized presentation record for one converted/blocked/excluded item."""

    key: str
    family: str
    source_name: str
    status: ConversionItemStatus
    source_scope: str = ""
    target_name: str = ""
    source_kind: str = ""
    target_kind: str = ""
    reason: str | None = None
    dependencies: tuple[str, ...] = ()
    details: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "family": self.family,
            "source_scope": self.source_scope,
            "source_kind": self.source_kind,
            "source_name": self.source_name,
            "target_kind": self.target_kind,
            "target_name": self.target_name,
            "status": self.status.value,
            "reason": self.reason,
            "dependencies": list(self.dependencies),
            **({"details": [{"label": label, "value": value} for label, value in self.details]} if self.details else {}),
        }


@dataclass(frozen=True, slots=True)
class ConversionDiagnostic:
    """Concise diagnostic message scoped to a conversion run."""

    code: str
    severity: str  # "info" | "warning" | "error"
    message: str
    family: str = "general"
    source_name: str = ""
    source_scope: str = ""
    target_kind: str = ""
    target_name: str = ""
    dependencies: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "family": self.family,
            "source_scope": self.source_scope,
            "source_name": self.source_name,
            "target_kind": self.target_kind,
            "target_name": self.target_name,
            "dependencies": list(self.dependencies),
        }


@dataclass(frozen=True, slots=True)
class ConversionOutput:
    """Retained validated output bound to one exact conversion revision."""

    conversion_id: str
    revision: int
    pair_id: str
    source_digest: str
    scope: str
    commands: tuple[str, ...]
    filename: str
    mimetype: str
    trailing_newline: bool
    is_partial: bool
    report: dict[str, Any] = field(default_factory=dict)

    @property
    def command_text(self) -> str:
        if not self.commands:
            return ""
        text = "\n".join(self.commands)
        return text + "\n" if self.trailing_newline else text

    @property
    def download_filename(self) -> str:
        if not self.is_partial:
            return self.filename
        stem, dot, ext = self.filename.partition(".")
        return f"{stem}_partial{dot}{ext}"

    def to_summary(self) -> dict[str, Any]:
        return {
            "filename": self.download_filename,
            "command_count": len(self.commands),
            "is_partial": self.is_partial,
            "export_available": len(self.commands) > 0,
            "offline_candidate": True,
            "destination_verified": False,
        }


@dataclass(frozen=True, slots=True)
class AssembledOutput:
    """Final validated and rendered result assembled from unit results."""

    status: ConversionStatus
    commands: tuple[str, ...]
    items: tuple[ConversionItem, ...]
    mappings: tuple[ConversionMappingField, ...]
    diagnostics: tuple[ConversionDiagnostic, ...]
    report: dict[str, Any] = field(default_factory=dict)
    is_partial: bool = False


@dataclass(slots=True)
class ConversionSession:
    """Lightweight in-memory conversion session owned by the engine."""

    conversion_id: str
    session_id: str | None
    source_id: str
    source_digest: str
    source_vendor: str
    pair: str
    scope: str
    options: dict[str, Any]
    revision: int
    status: ConversionStatus
    result: dict[str, Any]
    output: ConversionOutput
    created_at: float = 0.0
    updated_at: float = 0.0
    last_recomputed_families: tuple[str, ...] = ()
    last_reused_families: tuple[str, ...] = ()

    def to_response(self) -> dict[str, Any]:
        return dict(self.result)


class ConversionPairProvider(Protocol):
    """Authoritative pair definition supplying executable capability handlers."""

    pair_id: str
    source_vendor: str
    target_vendor: str
    target_version: str
    converter_version: str

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        """Return ordered executable capabilities for this pair."""
        ...

    def resolve_context(self, ctx: RunContext) -> ResolvedRun:
        """Resolve source scope and mapping intent once per run."""
        ...

    def finalize(
        self,
        unit_results: Mapping[str, UnitResult],
        *,
        analysis: Any,
        source_digest: str,
        scope: str,
        resolved: Any,
    ) -> AssembledOutput:
        """Validate cross-family invariants and render final target-native output."""
        ...


__all__ = [
    "VALID_SCOPES",
    "AssembledOutput",
    "ConversionCapability",
    "ConversionDiagnostic",
    "ConversionItem",
    "ConversionItemStatus",
    "ConversionMappingField",
    "ConversionOutput",
    "ConversionPairProvider",
    "ConversionSession",
    "ConversionStatus",
    "RunContext",
    "ResolvedRun",
    "UnitContext",
    "UnitHandler",
    "UnitResult",
]
