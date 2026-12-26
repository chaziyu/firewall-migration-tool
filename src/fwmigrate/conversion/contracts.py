"""Unified contracts for the offline conversion engine.

All supported conversion pairs share these request, capability, result, and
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
class ConversionCapability:
    """Authoritative definition of one supported configuration family for a pair."""

    family: str
    source_selector: str | Callable[[Any], Any]
    eligibility: str
    required_mappings: tuple[str, ...] = ()
    handler: str = ""
    dependencies: tuple[str, ...] = ()
    cache_boundary: str = "atomic_group"  # "object" | "family" | "atomic_group"
    scopes: frozenset[str] = frozenset({"full"})
    global_mapping_keys: tuple[str, ...] = ()
    display_name: str = ""

    def applies_to_scope(self, scope: str) -> bool:
        return scope in self.scopes

    def count_source_items(self, source: Any) -> int:
        if source is None:
            return 0
        if callable(self.source_selector):
            try:
                value = self.source_selector(source)
            except Exception:
                return 0
        else:
            value = getattr(source, self.source_selector, None)
        if value is None:
            return 0
        if isinstance(value, (list, tuple, dict, set, frozenset)):
            return len(value)
        return 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "family": self.family,
            "display_name": self.display_name or self.family.replace("_", " ").title(),
            "eligibility": self.eligibility,
            "required_mappings": list(self.required_mappings),
            "dependencies": list(self.dependencies),
            "cache_boundary": self.cache_boundary,
            "scopes": sorted(self.scopes),
        }


@dataclass(frozen=True, slots=True)
class ConversionMappingField:
    """Backend-authoritative mapping requirement returned to callers."""

    key: str
    label: str
    family: str = "general"
    value: Any = None
    suggested_value: Any = None
    required: bool = True
    choices: tuple[Any, ...] = ()
    status: str = "pending"  # "pending" | "confirmed" | "auto" | "blocked"
    reason: str | None = None
    source_scope: str | None = None
    source_name: str | None = None
    input_type: str = "text"  # "text" | "select" | "boolean"

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "label": self.label,
            "family": self.family,
            "value": self.value,
            "suggested_value": self.suggested_value,
            "required": self.required,
            "choices": list(self.choices),
            "status": self.status,
            "reason": self.reason,
            "source_scope": self.source_scope,
            "source_name": self.source_name,
            "input_type": self.input_type,
        }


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
    selectable: bool = True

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
            "selectable": self.selectable,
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "family": self.family,
            "source_scope": self.source_scope,
            "source_name": self.source_name,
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
    command_sha256: str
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
            "command_sha256": self.command_sha256,
            "is_partial": self.is_partial,
            "export_available": len(self.commands) > 0,
            "preview_lines": list(self.commands[:500]),
            "preview_truncated": len(self.commands) > 500,
        }


@dataclass(frozen=True, slots=True)
class PairConversionOutcome:
    """Result returned by a pair-specific ConversionAdapter."""

    status: ConversionStatus
    commands: tuple[str, ...]
    items: tuple[ConversionItem, ...]
    mappings: tuple[ConversionMappingField, ...]
    diagnostics: tuple[ConversionDiagnostic, ...]
    report: dict[str, Any] = field(default_factory=dict)
    is_partial: bool = False
    resolved_settings: dict[str, Any] = field(default_factory=dict)
    outside_scope_counts: dict[str, int] = field(default_factory=dict)
    cache_stats: dict[str, int] = field(default_factory=dict)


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
    target_settings: dict[str, Any]
    mappings: dict[str, Any]
    revision: int
    status: ConversionStatus
    result: dict[str, Any]
    output: ConversionOutput
    selected_keys: tuple[str, ...] | None = None
    created_at: float = 0.0
    updated_at: float = 0.0
    unit_fingerprints: dict[str, str] = field(default_factory=dict)
    last_recomputed_families: tuple[str, ...] = ()
    last_reused_families: tuple[str, ...] = ()

    def to_response(self) -> dict[str, Any]:
        return dict(self.result)


class ConversionAdapter(Protocol):
    """Unified protocol implemented by each of the six conversion pairs."""

    pair_id: str
    source_vendor: str
    target_vendor: str
    target_version: str
    converter_version: str

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        """Return the authoritative supported capabilities for this pair."""
        ...

    def convert(
        self,
        analysis: Any,
        *,
        source_digest: str,
        scope: str,
        target_settings: Mapping[str, Any],
        mappings: Mapping[str, Any],
        selected_keys: frozenset[str] | None = None,
        unit_cache: Any | None = None,
        dirty_families: frozenset[str] | None = None,
    ) -> PairConversionOutcome:
        """Execute scope-filtered conversion, validation, and rendering."""
        ...


# Backwards-compatibility alias kept minimal for existing vendor-neutral protocol imports.
class VendorSourceConfig(Protocol):
    """Opaque source-native vendor configuration."""


class VendorDerivedViews(Protocol):
    """Opaque source-native derived views."""


class PairMigrationPlanner(Protocol):
    """Plans supported conversion work for one directional vendor pair."""

    source_vendor: str
    target_vendor: str

    def plan(self, source: VendorSourceConfig, derived: VendorDerivedViews, **options: Any) -> Any:
        ...


__all__ = [
    "VALID_SCOPES",
    "ConversionAdapter",
    "ConversionCapability",
    "ConversionDiagnostic",
    "ConversionItem",
    "ConversionItemStatus",
    "ConversionMappingField",
    "ConversionOutput",
    "ConversionSession",
    "ConversionStatus",
    "PairConversionOutcome",
    "PairMigrationPlanner",
    "VendorDerivedViews",
    "VendorSourceConfig",
]
