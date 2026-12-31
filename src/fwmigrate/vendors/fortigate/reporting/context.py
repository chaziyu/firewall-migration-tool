"""Analysis-owned lazy report context shared by FortiGate Web and Excel adapters."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from ..derived import DerivedViews
from ..extraction.result import ExtractionResult
from ..extraction.source_inventory import SourceObjectRecord
from ..model.config import FortiGateConfig
from ..validation.index import ValidationIssueIndex
from ..validation.models import ValidationResult
from .nat import policy_nat_entries
from .system import fctems_inventory_counts
from .summary import object_counts
from .service_projection import project_service_rows


@dataclass(frozen=True, slots=True)
class SourceRecordIndexes:
    """Shared indexes over the extracted CLI evidence records."""

    by_path: dict[str, list[SourceObjectRecord]]
    by_identity: dict[tuple[str, str, str | None], list[SourceObjectRecord]]
    nested_by_parent: dict[tuple[str, str, str | None], list[SourceObjectRecord]]

    @classmethod
    def build(cls, extracted: ExtractionResult) -> SourceRecordIndexes:
        by_path: dict[str, list[SourceObjectRecord]] = defaultdict(list)
        by_identity: dict[tuple[str, str, str | None], list[SourceObjectRecord]] = defaultdict(list)
        nested_by_parent: dict[tuple[str, str, str | None], list[SourceObjectRecord]] = defaultdict(list)
        for record in extracted.source_objects:
            by_path[record.source_path].append(record)
            by_identity[(record.vdom, record.source_path, record.object_name)].append(record)
            if record.source_path.startswith("system interface "):
                parent = record.parent_objects[0] if record.parent_objects else None
                nested_by_parent[(record.vdom, "system interface", parent)].append(record)
        return cls(dict(by_path), dict(by_identity), dict(nested_by_parent))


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
    _policy_nat_index: tuple[Counter, dict[tuple[Any, Any], list[Any]]] | None = field(default=None, init=False, repr=False)
    _fctems_counts: dict[str, int] | None = field(default=None, init=False, repr=False)
    _address_kind_counts: dict[str, int] | None = field(default=None, init=False, repr=False)
    _engineer_audit: Any | None = field(default=None, init=False, repr=False)
    _object_counts: dict[str, int] | None = field(default=None, init=False, repr=False)
    _service_rows: tuple | None = field(default=None, init=False, repr=False)
    _source_record_indexes: SourceRecordIndexes | None = field(default=None, init=False, repr=False)

    @property
    def service_rows(self):
        if self._service_rows is None:
            self._service_rows = project_service_rows(self.derived.services)
        return self._service_rows

    @property
    def object_counts(self) -> dict[str, int]:
        if self._object_counts is None:
            self._object_counts = object_counts(self.config)
        return self._object_counts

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
        inventory = self.derived.typed_source_inventory
        if inventory is None:
            raise ValueError("Reporting requires the analyzed FortiGate source inventory")
        return inventory

    @property
    def typed_source_identity_index(self) -> Any:
        index = self.derived.typed_source_identity_index
        if index is None:
            raise ValueError("Reporting requires the analyzed FortiGate source identity index")
        return index

    @property
    def source_record_indexes(self) -> SourceRecordIndexes:
        if self.extracted is None:
            raise ValueError("Source record indexes require the extraction result")
        if self._source_record_indexes is None:
            self._source_record_indexes = SourceRecordIndexes.build(self.extracted)
        return self._source_record_indexes

    @property
    def source_coverage(self) -> tuple[tuple[str, ...], dict[str, int]]:
        if self.extracted is None:
            return (), {}
        return self.extracted.coverage.record_statuses, self.extracted.coverage.typed_counts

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
            self._address_kind_counts = dict(
                Counter(
                    item.address_kind.value for item in self.derived.address_semantics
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
