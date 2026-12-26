"""FortiGate Excel row builders (shared)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Iterator, Sequence

from fwmigrate.source_reporting import ExcelExportProfile
from fwmigrate.extraction.models import aggregate_record_status, extraction_status_label

from ...extraction.coverage import extraction_status, find_typed_source_object, supports_path
from ...security.extraction import sanitize_source_attributes
from ..excel_common import (
    _SOURCE_PATHS_BY_SHEET,
    _add_analysis_status,
    _excel_value,
    _safe_command_value,
    _sheet_for_domain,
    _source_category,
)

if TYPE_CHECKING:
    from ..excel import _ExcelContext


def _review_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for issue in context.validation.issues:
        row = {
            "Severity": issue.severity.value,
            "Area": issue.domain,
            "Object": issue.object_name,
            "VDOM": issue.vdom,
            "Field": issue.field,
            "Finding": issue.message,
            "Source Sheet": _sheet_for_domain(issue.domain),
            "Source Evidence": "Source Inventory" if context.profile is ExcelExportProfile.FULL else "Not included in FAST",
        }
        yield row

def _review_summary_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    del headers
    groups: dict[tuple[Any, ...], list[Any]] = {}
    for detail_row, issue in enumerate(context.validation.issues, start=4):
        key = (issue.severity.value, issue.domain, issue.vdom, issue.field, issue.message)
        groups.setdefault(key, []).append((detail_row, issue.object_name))
    for key in sorted(groups, key=lambda value: tuple("" if part is None else str(part) for part in value)):
        details = groups[key]
        objects = list(dict.fromkeys(name for _, name in details))
        object_sample = ", ".join(map(str, [name for name in objects if name not in (None, "")][:5]))
        yield {
            "Issue Group": " | ".join(str(part) for part in key if part not in (None, "")),
            "Severity": key[0], "Area": key[1], "VDOM": key[2], "Field": key[3],
            "Finding": key[4], "Occurrences": len(details),
            "Affected Objects": len(objects), "Object Sample": object_sample,
            "First Detail": f"Config Findings!A{details[0][0]}",
        }

def _unresolved_reference_rows(context: _ExcelContext, headers: Sequence[str]) -> Iterator[dict[str, Any]]:
    for item in context.derived.broken_references:
        yield {
                "Source VDOM": item.source_vdom,
                "Source Type": item.source_kind,
                "Source Object": item.source_name,
                "Field": item.source_field,
                "Reference": item.reference,
                "Expected Type": [kind.value for kind in item.expected_kinds],
                "Reason": "Reference could not be resolved in the same VDOM.",
            }
    return

def _unsupported_rows(context: _ExcelContext, headers: Sequence[str]) -> list[dict[str, Any]]:
    del headers
    return [
        {
            "Section": path,
            "VDOMs": ", ".join(sorted({record.vdom for record in context.source_by_path.get(path, ()) if record.vdom is not None})),
            "Source Records": count,
            "Primitive Registration": "REGISTERED" if path in context.registered_sections else "GENERIC",
            "Model Coverage": "SOURCE_ONLY",
            "Reason": (
                "Primitive source shapes are registered, but no dedicated FortiGate source model is defined."
                if path in context.registered_sections
                else "Explicit source is preserved generically, with no primitive registration or dedicated FortiGate model."
            ),
            "Raw Capture Location": (
                "Full Excel export / sanitized source evidence"
                if context.profile is ExcelExportProfile.FAST
                else "Source Inventory"
            ),
            "Source Evidence": f"{path}: {count} source record(s)",
        }
        for path, count in sorted(context.source_only_counts.items())
    ]

def _iter_fortigate_source_inventory_rows(
    context: _ExcelContext,
) -> Iterator[tuple[Any, ...]]:
    for record in context.extracted.source_objects:
        typed = find_typed_source_object(context.typed_source_identity_index, record)
        raw_extra = getattr(typed.model, "raw_extra", {}) if typed else {}
        status = extraction_status(supports_path(record.source_path), typed, record)
        if context.profile is ExcelExportProfile.FAST and status == "TYPED":
            continue
        status = extraction_status_label(status)
        registration = "REGISTERED" if record.source_path in context.registered_sections else "GENERIC"
        base = (
            _source_category(record.source_path),
            record.vdom,
            "Object" if record.object_name is not None else "Config",
            record.source_path,
            record.object_name,
            "\n".join(record.parent_objects) or None,
        )

        provenance = (
            record.cli_scope, " / ".join(record.cli_path),
            record.start_line_number, record.end_line_number,
        )
        if not record.commands:
            yield (*base, None, None, None, registration, status, len(raw_extra) if typed else None, *provenance)
            continue

        raw_extra_count = len(raw_extra) if typed else None
        for command in record.commands:
            yield (
                *base,
                command.operation,
                command.key,
                _excel_value(_safe_command_value(command.key, command.values)),
                registration,
                status,
                raw_extra_count,
                *provenance,
            )

def _coverage_rows(
    context: _ExcelContext,
    headers: Sequence[str],
) -> list[dict[str, Any]]:
    del headers

    rows: list[dict[str, Any]] = []

    paths = context.source_paths | frozenset(
        path for path, objects in context.typed_source_inventory.items() if objects
    )
    for path in sorted(paths):
        records = context.source_by_path.get(path, [])
        typed_objects = context.typed_source_inventory.get(path, ())
        typed_support = supports_path(path)
        statuses = [
            extraction_status(typed_support, find_typed_source_object(context.typed_source_identity_index, record), record)
            for record in records
        ]
        source_only = statuses.count("SOURCE_ONLY")
        model_gaps = statuses.count("MODEL_GAP")
        raw_extra_objects = sum(bool(getattr(item.model, "raw_extra", {})) for item in typed_objects)
        raw_extra_entries = sum(len(getattr(item.model, "raw_extra", {})) for item in typed_objects)

        rows.append(
            {
                "Source Section": path,
                "Found": "Yes",
                "Source Records": len(records),
                "Primitive Registration": "REGISTERED" if path in context.registered_sections else "GENERIC",
                "Model Coverage": extraction_status_label(aggregate_record_status(statuses)),
                "Typed Objects": len(typed_objects),
                "Raw Extra Objects": raw_extra_objects,
                "Raw Extra Entries": raw_extra_entries,
                "Model Gaps": model_gaps,
                "Source-only Records": source_only,
                "Line Start": min(
                    (
                        record.start_line_number
                        for record in records
                        if record.start_line_number is not None
                    ),
                    default=None,
                ),
                "Line End": max(
                    (
                        record.end_line_number
                        for record in records
                        if record.end_line_number is not None
                    ),
                    default=None,
                ),
                "Notes": (
                    "Typed extraction is declared, but source records are missing matching model objects."
                    if model_gaps
                    else "Dedicated FortiGate model represents this source path; additional explicit state is preserved in raw_extra."
                    if typed_support and raw_extra_objects
                    else "Dedicated FortiGate source model represents this source path."
                    if typed_support
                    else "Explicit source is preserved in Source Inventory; no dedicated FortiGate model is defined."
                ),
            }
        )

    return rows

def _generic_source_rows(
    sheet_name: str,
    context: _ExcelContext,
    headers: Sequence[str],
) -> Iterator[dict[str, Any]]:
    del headers

    paths = _SOURCE_PATHS_BY_SHEET.get(
        sheet_name,
        (),
    )

    for path in paths:
        for record in context.source_by_path.get(
            path,
            (),
        ):
            values = sanitize_source_attributes(
                record.values
            )

            if not values:
                row = {
                    "VDOM": record.vdom,
                    "Source Path": record.source_path,
                    "Object": record.object_name,
                    "Parent / Subsection": list(
                        record.parent_objects
                    ),
                    "Setting": None,
                    "Value": None,
                }

                _add_analysis_status(
                    row,
                    context,
                    vdom=record.vdom,
                    names=(record.object_name,),
                )

                yield row
                continue

            for setting, value in values.items():
                row = {
                    "VDOM": record.vdom,
                    "Source Path": record.source_path,
                    "Object": record.object_name,
                    "Parent / Subsection": list(
                        record.parent_objects
                    ),
                    "Setting": setting,
                    "Value": value,
                }

                _add_analysis_status(
                    row,
                    context,
                    vdom=record.vdom,
                    names=(record.object_name,),
                )

                yield row
