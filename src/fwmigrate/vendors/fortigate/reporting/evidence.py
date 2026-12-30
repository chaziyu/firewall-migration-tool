"""Neutral FortiGate source evidence and extraction coverage projections."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from fwmigrate.extraction.diagnostics import ExtractionEvidence, aggregate_diagnostics, classify_extraction
from fwmigrate.extraction.models import aggregate_record_status

from ..extraction.coverage import (
    build_typed_source_identity_index,
    build_typed_source_inventory,
    extraction_status,
    find_typed_source_object,
    supports_path,
)
from ..extraction.result import ExtractionResult
from ..security.extraction import sanitize_source_attributes, sanitize_source_value


def _diagnostic_status(status: str) -> str:
    # These outcomes come from the FortiOS typed identity lookup and source capture.
    evidence = {
        "TYPED": ExtractionEvidence(observed=True, mapped=True),
        "TYPED_WITH_RAW_EXTRA": ExtractionEvidence(observed=True, mapped=True, retained_extra=True),
        "SOURCE_ONLY": ExtractionEvidence(observed=True, retained_source=True),
        "MODEL_GAP": ExtractionEvidence(observed=True, retained_source=True),
        "EMPTY_SECTION": ExtractionEvidence(proven_empty=True),
    }.get(status, ExtractionEvidence(observed=True))
    return classify_extraction(evidence).value


def classify_source_evidence(
    extracted: ExtractionResult,
    *,
    typed_inventory: dict[str, list[Any]] | None = None,
    identity_index: Any | None = None,
) -> tuple[tuple[str, ...], dict[str, int]]:
    typed = typed_inventory if typed_inventory is not None else build_typed_source_inventory(extracted.config)
    index = identity_index if identity_index is not None else build_typed_source_identity_index(typed)
    statuses = tuple(
        extraction_status(supports_path(record.source_path), find_typed_source_object(index, record), record)
        for record in extracted.source_objects
    )
    return statuses, {path: len(items) for path, items in typed.items() if items}


def diagnostic_inventory_rows(extracted: ExtractionResult, source_coverage=None):
    statuses, _ = source_coverage if source_coverage is not None else classify_source_evidence(extracted)
    for record, status in zip(extracted.source_objects, statuses, strict=True):
        yield {
            "source_path": record.source_path,
            "name": record.object_name,
            "source_context": record.vdom,
            "source_record_id": f"line:{record.start_line_number}" if record.start_line_number is not None else None,
            "diagnostic_status": _diagnostic_status(status),
            "measurement_unit": "RECORD",
            "verification": "UNVERIFIED",
        }


def source_evidence(
    extracted: ExtractionResult,
    *,
    include_commands: bool = True,
    include_inventory: bool = True,
    source_coverage: tuple[tuple[str, ...], dict[str, int]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    record_statuses, typed_counts = (
        source_coverage if source_coverage is not None else classify_source_evidence(extracted)
    )
    by_path: dict[str, Counter] = defaultdict(Counter)
    records = []
    counts: Counter = Counter()
    for record, status in zip(extracted.source_objects, record_statuses, strict=True):
        by_path[record.source_path][status] += 1
        counts[status] += 1
        if not include_inventory:
            continue
        entry: dict[str, Any] = {
            "name": record.object_name,
            "vdom": record.vdom,
            "source_path": record.source_path,
            "source_record_id": f"line:{record.start_line_number}" if record.start_line_number is not None else None,
            "cli_scope": record.cli_scope,
            "cli_path": list(record.cli_path),
            "parent_objects": list(record.parent_objects),
            "extraction_status": status,
            "diagnostic_status": _diagnostic_status(status),
            "values": (
                dict(record.values)
                if record.values_sanitized
                else sanitize_source_attributes(record.values, preserve_keys=True)
            ),
            "explicit_fields": list(record.explicit_fields),
            "unset_fields": list(record.unset_fields),
            "start_line_number": record.start_line_number,
            "end_line_number": record.end_line_number,
        }
        if include_commands:
            entry["commands"] = [
                {
                    "operation": command.operation,
                    "field": command.key,
                    "values": sanitize_source_value(command.key, list(command.values)),
                    "line_number": command.line_number,
                }
                for command in record.commands
            ]
        else:
            entry["command_count"] = len(record.commands)
        records.append(entry)
    coverage = []
    for path in sorted(by_path.keys() | typed_counts.keys()):
        statuses = by_path[path]
        diagnostic_counts = Counter()
        for status, count in statuses.items():
            diagnostic_counts[_diagnostic_status(status)] += count
        coverage.append(
            {
                "source_path": path,
                "source_records": sum(statuses.values()),
                "typed_objects": typed_counts.get(path, 0),
                "status": aggregate_record_status(statuses),
                "diagnostic_status": aggregate_diagnostics(diagnostic_counts).value,
                "measurement_unit": "RECORD",
                "measurement_basis": "NATIVE_OCCURRENCE",
                "status_counts": dict(diagnostic_counts),
                "source_only_records": statuses["SOURCE_ONLY"],
                "empty_sections": statuses["EMPTY_SECTION"],
                "model_gaps": statuses["MODEL_GAP"],
                "typed_with_additional_settings": statuses["TYPED_WITH_RAW_EXTRA"],
            }
        )
    return (
        {
            "records": len(extracted.source_objects),
            "source_only_count": counts["SOURCE_ONLY"],
            "unsupported_count": counts["SOURCE_ONLY"],
            "empty_section_count": counts["EMPTY_SECTION"],
            "model_gap_count": counts["MODEL_GAP"],
            "typed_with_additional_settings_count": counts["TYPED_WITH_RAW_EXTRA"],
        },
        {"extraction_coverage": coverage, "source_inventory": records},
    )
