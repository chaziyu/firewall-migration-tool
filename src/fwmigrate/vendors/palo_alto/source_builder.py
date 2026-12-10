"""PAN-OS source loading, inventory capture, and typed extraction orchestration."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from time import perf_counter

from fwmigrate.extraction.sanitize import sanitize_raw_text
from fwmigrate.source_reporting.metrics import SourceReportMetrics

from .extraction.extractor import extract_typed, registered_typed_collections, registered_typed_domains
from .model import PANOSConfig
from .schema_registry import match_path_spec
from .sanitization import sanitize_panos_element, sanitize_panos_value
from .source_context import walk_pan_source
from .source_model import PANExtractionIssue, PANSourceRecord, PANScope, pan_scope_identity
from .xml_loader import load_pan_source


_EXCLUDED_UNSUPPORTED_ROOTS = frozenset({"config", "devices", "device", "shared", "vsys"})


def _record_value(element: ET.Element) -> dict[str, object]:
    values: dict[str, object] = {}
    for child in element:
        if child.tag == "member":
            values.setdefault("member", []).append((child.text or "").strip())
            continue
        if len(child) == 0 and (child.text or "").strip():
            values[child.tag] = (child.text or "").strip()
        elif len(child):
            values[child.tag] = [sanitize_panos_value(item.tag, item.get("name") or (item.text or "").strip()) for item in child]
    return values


def _inventory_record(element: ET.Element, path: tuple[str, ...], context, source_order: int) -> PANSourceRecord:
    record = PANSourceRecord(kind=path[-2] if len(path) > 1 else "entry", source_path="/".join(path), name=element.get("name"), scope=context.scope, rulebase_position=context.rulebase_position, values=_record_value(element), source_order=source_order, source_ancestry=context.source_ancestry)
    record._retain_source_element(element)
    return record


def _inventory_unsupported_branch(element: ET.Element, path: tuple[str, ...], context, source_order: int) -> PANSourceRecord:
    record = PANSourceRecord(kind=element.tag, source_path="/".join(path), name=element.get("name"), scope=context.scope,
        rulebase_position=context.rulebase_position, values=_record_value(element),
        source_order=source_order, source_ancestry=context.source_ancestry)
    record._retain_source_element(element)
    return record


def build_panos_config(content: str, *, metrics: SourceReportMetrics | None = None) -> PANOSConfig:
    started = perf_counter() if metrics is not None else None
    source = load_pan_source(content)
    if metrics is not None:
        metrics.add("source.parse", (perf_counter() - started) * 1000)
        started = perf_counter()
    sanitize_panos_element(source.root)
    if metrics is not None:
        metrics.add("source.sanitize", (perf_counter() - started) * 1000)
    scopes: list[PANScope] = []
    seen_scope_ids: set[str] = set()
    previous_scope: PANScope | None = None
    records: list[PANSourceRecord] = []
    unknown_paths: list[str] = []
    extraction_issues: list[PANExtractionIssue] = []
    typed: dict[str, list[object]] = {collection: [] for collection in registered_typed_collections()}
    preserved_branch_paths: set[tuple[str, ...]] = set()
    typed_domains = registered_typed_domains()
    started = perf_counter() if metrics is not None else None
    for element, path, context in walk_pan_source(source.root):
        scope = context.scope
        if scope is not previous_scope:
            previous_scope = scope
            if scope is not None:
                scope_id = pan_scope_identity(scope)
                if scope_id not in seen_scope_ids:
                    seen_scope_ids.add(scope_id)
                    scopes.append(scope)
        if preserved_branch_paths and any(path[:i] in preserved_branch_paths for i in range(1, len(path))):
            continue
        spec = match_path_spec(path)
        has_record = element.tag == "entry" or (spec is not None and spec.name in typed_domains)
        if has_record:
            record_builder = _inventory_record if element.tag == "entry" else _inventory_unsupported_branch
            records.append(record_builder(element, path, context, len(records) + 1))
            source_order = len(records)
        elif spec is None:
            # Keep maximal unsupported branches that are outside an inventoried
            # entry. Their descendants cannot contain separate entry records, so
            # one source-only record preserves their path and sanitized evidence.
            if (
                path[-1] not in _EXCLUDED_UNSUPPORTED_ROOTS
                and "entry" not in path[:-1]
                and not any(child.tag == "entry" for child in element.iter() if child is not element)
            ):
                records.append(_inventory_unsupported_branch(element, path, context, len(records) + 1))
                preserved_branch_paths.add(path)
            continue
        else:
            source_order = len(records) + 1
        try:
            result = extract_typed(element, path, context, source_order, spec=spec)
        except Exception as error:
            # Inventory is source evidence; a typed-model defect must not make
            # the source disappear or prevent the remaining tree from loading.
            unknown_paths.append("/".join(path))
            extraction_issues.append(PANExtractionIssue(
                source_path="/".join(path), source_name=element.get("name"), source_order=source_order,
                scope=context.scope, domain=spec.name if spec else None,
                exception_type=type(error).__name__, message=sanitize_raw_text(str(error))[:500],
            ))
            if has_record:
                records[-1].unsupported = True
            continue
        if result is not None:
            collection, model = result
            typed[collection].append(model)
    config = PANOSConfig(hostname=source.hostname, source_version=source.source_version, detail_version=source.detail_version, scopes=scopes, **typed, source_inventory=records, unknown_paths=unknown_paths, extraction_issues=extraction_issues)
    if metrics is not None:
        metrics.add("source.extract_inventory", (perf_counter() - started) * 1000)
    return config
