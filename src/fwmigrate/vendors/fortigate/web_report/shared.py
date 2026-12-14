"""FortiGate web report shared helpers."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any, Iterable

from pydantic import BaseModel

from ..relationships.references import ReferenceKind, resolve_scoped_reference, resolve_dns_domain_filter_table, ReferenceIndex
from ..model.source import FGConfig
from ..validation.index import ValidationIssueIndex
from ..security.extraction import (
    _FORTIOS_ENC_TOKEN_RE,
    _FORTIOS_ENC_VALUE_RE,
    _classify_source_key,
    _normalize_source_key,
    sanitize_source_attributes,
    sanitize_source_value,
)
from ..extraction.result import ExtractionResult
from ..extraction.coverage import (
    build_typed_source_inventory, build_typed_source_identity_index,
    find_typed_source_object, extraction_status, supports_path,
)




_PRIMITIVE_TYPES = (str, int, float, bool)


def classify_source_evidence(extracted: ExtractionResult) -> tuple[tuple[str, ...], dict[str, int]]:
    typed = build_typed_source_inventory(extracted.config)
    index = build_typed_source_identity_index(typed)
    statuses = tuple(
        extraction_status(supports_path(record.source_path), find_typed_source_object(index, record), record)
        for record in extracted.source_objects
    )
    return statuses, {path: len(items) for path, items in typed.items() if items}

def _source_evidence(
    extracted: ExtractionResult,
    *,
    include_commands: bool = True,
    include_inventory: bool = True,
    source_coverage: tuple[tuple[str, ...], dict[str, int]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    record_statuses, typed_counts = source_coverage if source_coverage is not None else classify_source_evidence(extracted)
    by_path: dict[str, Counter] = defaultdict(Counter)
    records = []
    counts: Counter = Counter()
    for record, status in zip(extracted.source_objects, record_statuses, strict=True):
        by_path[record.source_path][status] += 1
        counts[status] += 1
        if not include_inventory:
            continue
        entry: dict[str, Any] = {
            "name": record.object_name, "vdom": record.vdom, "source_path": record.source_path,
            "cli_scope": record.cli_scope, "cli_path": list(record.cli_path),
            "parent_objects": list(record.parent_objects), "extraction_status": status,
            "values": (
                dict(record.values)
                if record.values_sanitized
                else sanitize_source_attributes(record.values, preserve_keys=True)
            ),
            "explicit_fields": list(record.explicit_fields),
            "unset_fields": list(record.unset_fields), "start_line_number": record.start_line_number,
            "end_line_number": record.end_line_number,
        }
        if include_commands:
            entry["commands"] = [
                {"operation": command.operation, "field": command.key,
                 "values": sanitize_source_value(command.key, list(command.values)),
                 "line_number": command.line_number}
                for command in record.commands
            ]
        else:
            entry["command_count"] = len(record.commands)
        records.append(entry)
    coverage = []
    for path in sorted(by_path.keys() | typed_counts.keys()):
        statuses = by_path[path]
        coverage.append({
            "source_path": path, "source_records": sum(statuses.values()), "typed_objects": typed_counts.get(path, 0),
            "status": "MODEL_GAP" if statuses["MODEL_GAP"] else next(iter(statuses)) if len(statuses) == 1 else "MIXED",
            "source_only_records": statuses["SOURCE_ONLY"], "empty_sections": statuses["EMPTY_SECTION"],
            "model_gaps": statuses["MODEL_GAP"], "typed_with_additional_settings": statuses["TYPED_WITH_RAW_EXTRA"],
        })
    return ({"records": len(extracted.source_objects), "source_only_count": counts["SOURCE_ONLY"],
             "unsupported_count": counts["SOURCE_ONLY"], "empty_section_count": counts["EMPTY_SECTION"],
             "model_gap_count": counts["MODEL_GAP"], "typed_with_additional_settings_count": counts["TYPED_WITH_RAW_EXTRA"]},
            {"extraction_coverage": coverage, "source_inventory": records})

def _sanitize_pre_sanitized_field(key: str, detail: Any) -> Any:
    """Sanitize a field whose nested dict/BaseModel values were already sanitized by _source_details."""
    norm_key = _normalize_source_key(key)
    classification = _classify_source_key(norm_key)
    if classification == 1:
        return detail
    if classification == 2:
        return "[REDACTED]"
    t = type(detail)
    if t is str:
        if "ENC" in detail and _FORTIOS_ENC_VALUE_RE.match(detail):
            return "[REDACTED]"
        return detail
    if t is list:
        if (
            len(detail) == 2
            and detail[0] == "ENC"
            and type(detail[1]) is str
            and _FORTIOS_ENC_TOKEN_RE.match(detail[1])
        ):
            return "[REDACTED]"
        return [
            "[REDACTED]"
            if (type(item) is str or isinstance(item, str))
            and "ENC" in item
            and _FORTIOS_ENC_VALUE_RE.match(item)
            else item
            for item in detail
        ]
    if isinstance(detail, str) and "ENC" in detail and _FORTIOS_ENC_VALUE_RE.match(detail):
        return "[REDACTED]"
    return detail

def _all_model_fields(
    model_type: type[BaseModel],
) -> tuple[tuple[str, str], ...]:
    fields: list[tuple[str, str]] = []
    for name in model_type.model_fields:
        if name == "raw_extra":
            fields.append(("raw_extra", "additional_settings"))
        elif name == "explicit_fields":
            fields.append(("explicit_fields", "explicit_fields"))
        else:
            fields.append((name, _normalize_source_key(name)))
    return tuple(fields)

def _projected_model_fields(
    model_type: type[BaseModel],
    allowed_fields: frozenset[str],
) -> tuple[tuple[str, str], ...]:
    return tuple(
        (name, target_key)
        for name, target_key in _all_model_fields(model_type)
        if name in {"raw_extra", "explicit_fields"} or target_key in allowed_fields
    )

def _source_details(
    value: Any,
    *,
    allowed_fields: frozenset[str] | None = None,
) -> Any:
    """Retain explicit source detail and safe nested evidence without adding defaults."""
    if value is None or type(value) in _PRIMITIVE_TYPES:
        return value
    if isinstance(value, BaseModel):
        row = {}
        fields_set = value.model_fields_set
        field_pairs = (
            _projected_model_fields(type(value), allowed_fields)
            if allowed_fields is not None
            else _all_model_fields(type(value))
        )
        for name, target_key in field_pairs:
            item = getattr(value, name)
            if name == "raw_extra":
                row[target_key] = _source_details(item)
            elif name == "explicit_fields":
                row[target_key] = sorted(item)
            elif type(item) is list and not item and name not in fields_set:
                row[target_key] = None
            else:
                detail = _source_details(item)
                row[target_key] = _sanitize_pre_sanitized_field(target_key, detail)
        return row
    t = type(value)
    if t is dict:
        row = {}
        for key, item in value.items():
            norm_key = _normalize_source_key(key)
            row[norm_key] = _sanitize_pre_sanitized_field(norm_key, _source_details(item))
        return row
    if t is list or t is tuple:
        return [_source_details(item) for item in value]
    if isinstance(value, (list, tuple)):
        return [_source_details(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return value

def _dnsfilter_profile_details(config: FGConfig, profile: Any, tables) -> dict[str, Any]:
    details = _source_details(profile)
    status, table = resolve_dns_domain_filter_table(
        config, vdom=profile.vdom or "root", table_id=profile.domain_filter_table, tables=tables
    )
    details["domain_filter_table_resolution"] = status
    details["domain_filter_table_name"] = table.name if table is not None else None
    return details

def _ssl_ssh_profile_details(index: ReferenceIndex, profile: Any) -> dict[str, Any]:
    details = _source_details(profile)
    for exemption in details.get("exemptions") or []:
        selector = exemption.get("address") if exemption.get("type") == "address" else exemption.get("address6")
        kind = ReferenceKind.ADDRESS if exemption.get("type") == "address" else ReferenceKind.ADDRESS6
        exemption["address_resolution"] = [resolve_scoped_reference(index, kind=kind, vdom=profile.vdom or "root", name=selector)[0]] if selector and exemption.get("type") in {"address", "address6"} else []
    return details

def _messages(
    issue_index: ValidationIssueIndex,
    *,
    vdom: str,
    names: Iterable[object],
    domains: Iterable[str] = (),
) -> list[str]:
    return [
        issue.message
        for issue in issue_index.issues_for(vdom, names, domains)
    ]

def _review(*groups: Iterable[str]) -> str | None:
    messages = list(dict.fromkeys(message for group in groups for message in group))
    return "; ".join(messages) or None

def _source_rows(items: Iterable[Any], fields: tuple[str, ...]) -> list[dict[str, Any]]:
    """Project reviewed source fields plus sanitized evidence and explicitness."""
    allowed = frozenset(fields)
    keep = allowed | {"additional_settings", "explicit_fields"}
    rows = []
    for item in items:
        if isinstance(item, BaseModel):
            rows.append(_source_details(item, allowed_fields=allowed))
        else:
            details = _source_details(item)
            rows.append({key: value for key, value in details.items() if key in keep})
    return rows
