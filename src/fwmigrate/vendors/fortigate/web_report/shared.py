"""FortiGate web report shared helpers."""

from __future__ import annotations

from collections import Counter, defaultdict
from functools import cache, lru_cache
from typing import Any, Iterable

from pydantic import BaseModel
from fwmigrate.extraction.models import aggregate_record_status
from fwmigrate.extraction.diagnostics import ExtractionEvidence, aggregate_diagnostics, classify_extraction

from ..relationships.references import ReferenceIndex, ReferenceKind
from ..relationships.references.dns import resolve_dns_domain_filter_table
from ..relationships.references.resolver import resolve_scoped_reference
from ..model.config import FortiGateConfig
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
_NON_STR_PRIMITIVE_TYPES = (int, float, bool)
_FIELD_REGULAR = 0
_FIELD_RAW_EXTRA = 1
_FIELD_EXPLICIT_FIELDS = 2


def _diagnostic_status(status):
    # These outcomes come from the FortiOS typed identity lookup and source capture.
    evidence = {
        "TYPED": ExtractionEvidence(observed=True, mapped=True),
        "TYPED_WITH_RAW_EXTRA": ExtractionEvidence(observed=True, mapped=True, retained_extra=True),
        "SOURCE_ONLY": ExtractionEvidence(observed=True, retained_source=True),
        "MODEL_GAP": ExtractionEvidence(observed=True, retained_source=True),
        "EMPTY_SECTION": ExtractionEvidence(proven_empty=True),
    }.get(status, ExtractionEvidence(observed=True))
    return classify_extraction(evidence).value


def classify_source_evidence(extracted: ExtractionResult) -> tuple[tuple[str, ...], dict[str, int]]:
    typed = build_typed_source_inventory(extracted.config)
    index = build_typed_source_identity_index(typed)
    statuses = tuple(
        extraction_status(supports_path(record.source_path), find_typed_source_object(index, record), record)
        for record in extracted.source_objects
    )
    return statuses, {path: len(items) for path, items in typed.items() if items}


def diagnostic_inventory_rows(extracted, source_coverage=None):
    statuses, _ = source_coverage if source_coverage is not None else classify_source_evidence(extracted)
    for record, status in zip(extracted.source_objects, statuses, strict=True):
        yield {"source_path": record.source_path, "name": record.object_name, "source_context": record.vdom,
               "source_record_id": f"line:{record.start_line_number}" if record.start_line_number is not None else None,
               "diagnostic_status": _diagnostic_status(status), "measurement_unit": "RECORD",
               "verification": "UNVERIFIED"}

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
            "source_record_id": f"line:{record.start_line_number}" if record.start_line_number is not None else None,
            "cli_scope": record.cli_scope, "cli_path": list(record.cli_path),
            "parent_objects": list(record.parent_objects), "extraction_status": status,
            "diagnostic_status": _diagnostic_status(status),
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
        diagnostic_counts = Counter()
        for status, count in statuses.items():
            diagnostic_counts[_diagnostic_status(status)] += count
        coverage.append({
            "source_path": path, "source_records": sum(statuses.values()), "typed_objects": typed_counts.get(path, 0),
            "status": aggregate_record_status(statuses),
            "diagnostic_status": aggregate_diagnostics(diagnostic_counts).value,
            "measurement_unit": "RECORD", "measurement_basis": "NATIVE_OCCURRENCE",
            "status_counts": dict(diagnostic_counts),
            "source_only_records": statuses["SOURCE_ONLY"], "empty_sections": statuses["EMPTY_SECTION"],
            "model_gaps": statuses["MODEL_GAP"], "typed_with_additional_settings": statuses["TYPED_WITH_RAW_EXTRA"],
        })
    return ({"records": len(extracted.source_objects), "source_only_count": counts["SOURCE_ONLY"],
             "unsupported_count": counts["SOURCE_ONLY"], "empty_section_count": counts["EMPTY_SECTION"],
             "model_gap_count": counts["MODEL_GAP"], "typed_with_additional_settings_count": counts["TYPED_WITH_RAW_EXTRA"]},
            {"extraction_coverage": coverage, "source_inventory": records})

def _sanitize_inspected_detail(detail: Any) -> Any:
    """Sanitize a non-exempt pre-converted detail value without re-walking dicts."""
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


def _sanitize_pre_sanitized_field(key: str, detail: Any) -> Any:
    """Sanitize a field whose nested dict/BaseModel values were already sanitized by _source_details."""
    norm_key = _normalize_source_key(key)
    classification = _classify_source_key(norm_key)
    if classification == 1:
        return detail
    if classification == 2:
        return "[REDACTED]"
    return _sanitize_inspected_detail(detail)


@cache
def _all_model_field_specs(
    model_type: type[BaseModel],
) -> tuple[tuple[str, str, int, int], ...]:
    specs: list[tuple[str, str, int, int]] = []
    for name in model_type.model_fields:
        if name in {"source_scope", "source_key", "source_parents", "unset_fields"}:
            continue
        if name == "raw_extra":
            specs.append(("raw_extra", "additional_settings", _FIELD_RAW_EXTRA, 0))
        elif name == "explicit_fields":
            specs.append(("explicit_fields", "explicit_fields", _FIELD_EXPLICIT_FIELDS, 0))
        else:
            norm_key = _normalize_source_key(name)
            specs.append((name, norm_key, _FIELD_REGULAR, int(_classify_source_key(norm_key))))
    return tuple(specs)


@lru_cache(maxsize=256)
def _projected_model_field_specs(
    model_type: type[BaseModel],
    allowed_fields: frozenset[str],
) -> tuple[tuple[str, str, int, int], ...]:
    return tuple(
        spec
        for spec in _all_model_field_specs(model_type)
        if spec[2] != _FIELD_REGULAR or spec[1] in allowed_fields
    )


@cache
def _all_model_fields(
    model_type: type[BaseModel],
) -> tuple[tuple[str, str], ...]:
    return tuple((name, target_key) for name, target_key, _kind, _cls in _all_model_field_specs(model_type))


@lru_cache(maxsize=256)
def _projected_model_fields(
    model_type: type[BaseModel],
    allowed_fields: frozenset[str],
) -> tuple[tuple[str, str], ...]:
    return tuple(
        (name, target_key)
        for name, target_key, _kind, _cls in _projected_model_field_specs(model_type, allowed_fields)
    )


@lru_cache(maxsize=64)
def _allowed_field_set(fields: tuple[str, ...]) -> frozenset[str]:
    return frozenset(fields)


def _convert_and_sanitize_list(items: list[Any], *, inspect_enc: bool) -> Any:
    if inspect_enc and len(items) == 2 and items[0] == "ENC" and type(items[1]) is str and _FORTIOS_ENC_TOKEN_RE.match(items[1]):
        return "[REDACTED]"
    result: list[Any] = []
    append = result.append
    for elem in items:
        elem_type = type(elem)
        if elem is None or elem_type in _NON_STR_PRIMITIVE_TYPES:
            append(elem)
        elif elem_type is str:
            if inspect_enc and "ENC" in elem and _FORTIOS_ENC_VALUE_RE.match(elem):
                append("[REDACTED]")
            else:
                append(elem)
        else:
            converted = _source_details(elem)
            if inspect_enc and isinstance(converted, str) and "ENC" in converted and _FORTIOS_ENC_VALUE_RE.match(converted):
                append("[REDACTED]")
            else:
                append(converted)
    return result


def _source_details(
    value: Any,
    *,
    allowed_fields: frozenset[str] | None = None,
) -> Any:
    """Retain explicit source detail and safe nested evidence without adding defaults."""
    if value is None or type(value) in _PRIMITIVE_TYPES:
        return value
    t = type(value)
    if t is dict:
        row: dict[str, Any] = {}
        for key, item in value.items():
            norm_key = _normalize_source_key(key)
            classification = _classify_source_key(norm_key)
            if classification == 2:
                row[norm_key] = "[REDACTED]"
                continue
            if item is None:
                row[norm_key] = None
                continue
            item_type = type(item)
            if item_type in _NON_STR_PRIMITIVE_TYPES:
                row[norm_key] = item
            elif item_type is str:
                row[norm_key] = (
                    "[REDACTED]"
                    if classification == 0 and "ENC" in item and _FORTIOS_ENC_VALUE_RE.match(item)
                    else item
                )
            elif item_type is list:
                row[norm_key] = _convert_and_sanitize_list(item, inspect_enc=(classification == 0))
            else:
                detail = _source_details(item)
                row[norm_key] = detail if classification == 1 else _sanitize_inspected_detail(detail)
        return row
    if t is list or t is tuple:
        return [_source_details(item) for item in value]
    if isinstance(value, BaseModel):
        row = {}
        fields_set = value.model_fields_set
        field_specs = (
            _projected_model_field_specs(t, allowed_fields)
            if allowed_fields is not None
            else _all_model_field_specs(t)
        )
        for name, target_key, field_kind, classification in field_specs:
            item = getattr(value, name)
            if field_kind == _FIELD_RAW_EXTRA:
                row[target_key] = _source_details(item)
                continue
            if field_kind == _FIELD_EXPLICIT_FIELDS:
                row[target_key] = sorted(item)
                continue
            item_type = type(item)
            if item_type is list and not item and name not in fields_set:
                row[target_key] = None
                continue
            if classification == 2:
                row[target_key] = "[REDACTED]"
                continue
            if item is None or item_type in _NON_STR_PRIMITIVE_TYPES:
                row[target_key] = item
            elif item_type is str:
                row[target_key] = (
                    "[REDACTED]"
                    if classification == 0 and "ENC" in item and _FORTIOS_ENC_VALUE_RE.match(item)
                    else item
                )
            elif item_type is list:
                row[target_key] = _convert_and_sanitize_list(item, inspect_enc=(classification == 0))
            else:
                detail = _source_details(item)
                row[target_key] = detail if classification == 1 else _sanitize_inspected_detail(detail)
        return row
    if isinstance(value, (list, tuple)):
        return [_source_details(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    return value

def _dnsfilter_profile_details(config: FortiGateConfig, profile: Any, tables) -> dict[str, Any]:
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

def _source_rows(items: Iterable[Any], fields: tuple[str, ...] | frozenset[str]) -> list[dict[str, Any]]:
    """Project reviewed source fields plus sanitized evidence and explicitness."""
    allowed = fields if isinstance(fields, frozenset) else _allowed_field_set(tuple(fields))
    keep: frozenset[str] | None = None
    rows = []
    for item in items:
        if isinstance(item, BaseModel):
            rows.append(_source_details(item, allowed_fields=allowed))
        else:
            if keep is None:
                keep = allowed | {"additional_settings", "explicit_fields"}
            details = _source_details(item)
            rows.append({key: value for key, value in details.items() if key in keep})
    return rows
