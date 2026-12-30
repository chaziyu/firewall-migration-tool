"""Analysis-owned lazy report context shared by FortiGate Web and Excel adapters."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from ..address_semantics import classify_address
from ..derived import DerivedViews
from ..extraction.coverage import (
    build_typed_source_identity_index,
    build_typed_source_inventory,
)
from ..extraction.result import ExtractionResult
from ..model.config import FortiGateConfig
from ..validation.index import ValidationIssueIndex
from ..validation.models import ValidationResult
from .evidence import classify_source_evidence
from .nat import policy_nat_entries
from .system import fctems_inventory_counts


@dataclass
class ReportContext:
    """Lazy, read-only reporting context bound to one immutable analysis result.

    Holds no workbook state, Web payloads, target conversion outputs, or global
    caches. Request-specific options (profile, source_name, detail_section,
    include_source_commands) remain in adapters.
    """

    config: FortiGateConfig
    derived: DerivedViews
    validation: ValidationResult
    extracted: ExtractionResult | None = None
    top_level_sections: int = 0

    _validation_index: ValidationIssueIndex | None = field(default=None, init=False, repr=False)
    _typed_source_inventory: dict[str, list[Any]] | None = field(default=None, init=False, repr=False)
    _typed_source_identity_index: Any | None = field(default=None, init=False, repr=False)
    _source_coverage: tuple[tuple[str, ...], dict[str, int]] | None = field(default=None, init=False, repr=False)
    _policy_nat_index: tuple[Counter, dict[tuple[Any, Any], list[Any]]] | None = field(default=None, init=False, repr=False)
    _fctems_counts: dict[str, int] | None = field(default=None, init=False, repr=False)
    _address_kind_counts: dict[str, int] | None = field(default=None, init=False, repr=False)
    _engineer_audit: Any | None = field(default=None, init=False, repr=False)

    @property
    def version(self) -> str | None:
        return self.extracted.source_metadata.fortios_version if self.extracted is not None else None

    @property
    def source_metadata(self):
        return self.extracted.source_metadata if self.extracted is not None else None

    @property
    def validation_index(self) -> ValidationIssueIndex:
        if self._validation_index is None:
            self._validation_index = ValidationIssueIndex(self.validation)
        return self._validation_index

    @property
    def typed_source_inventory(self) -> dict[str, list[Any]]:
        if self._typed_source_inventory is None:
            self._typed_source_inventory = build_typed_source_inventory(self.config)
        return self._typed_source_inventory

    @property
    def typed_source_identity_index(self) -> Any:
        if self._typed_source_identity_index is None:
            self._typed_source_identity_index = build_typed_source_identity_index(
                self.typed_source_inventory
            )
        return self._typed_source_identity_index

    @property
    def source_coverage(self) -> tuple[tuple[str, ...], dict[str, int]]:
        if self.extracted is None:
            return (), {}
        if self._source_coverage is None:
            self._source_coverage = classify_source_evidence(
                self.extracted,
                typed_inventory=self.typed_source_inventory,
                identity_index=self.typed_source_identity_index,
            )
        return self._source_coverage

    @property
    def policy_nat_index(self) -> tuple[Counter, dict[tuple[Any, Any], list[Any]]]:
        if self._policy_nat_index is None:
            self._policy_nat_index = policy_nat_entries(self.config, self.derived)
        return self._policy_nat_index

    @property
    def fctems_counts(self) -> dict[str, int]:
        if self._fctems_counts is None:
            self._fctems_counts = fctems_inventory_counts(self.config.identity.forticlient_ems_entries)
        return self._fctems_counts

    @property
    def address_kind_counts(self) -> dict[str, int]:
        if self._address_kind_counts is None:
            version = self.version
            self._address_kind_counts = dict(
                Counter(
                    classify_address(item, fortios_version=version).address_kind.value
                    for item in self.config.objects.addresses
                )
            )
        return self._address_kind_counts

    @property
    def engineer_audit(self) -> Any:
        if self._engineer_audit is None:
            from ..security_audit import build_fortigate_security_audit

            self._engineer_audit = build_fortigate_security_audit(
                self.config,
                self.derived,
                metadata=self.source_metadata,
            )
        return self._engineer_audit

    def matches(
        self,
        *,
        config: FortiGateConfig,
        derived: DerivedViews,
        validation: ValidationResult,
        extracted: ExtractionResult | None = None,
    ) -> bool:
        """Return True iff this context belongs to the exact same immutable inputs."""
        if self.config is not config or self.derived is not derived or self.validation is not validation:
            return False
        if extracted is not None and self.extracted is not extracted:
            return False
        return True
