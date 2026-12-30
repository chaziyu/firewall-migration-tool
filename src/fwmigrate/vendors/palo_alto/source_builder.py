"""PAN-OS source loading, inventory capture, and typed extraction orchestration."""

from __future__ import annotations

from dataclasses import replace
import io
from time import perf_counter
from typing import Any
import xml.etree.ElementTree as ET

from fwmigrate.sanitization.secret_redaction import sanitize_raw_text
from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from fwmigrate.vendors.palo_alto.model.common.source_identity import PANExtractionIssue, PANSourceRecord
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig, compose_panos_domains

from .extraction.context import PANWalkContext, transition_context, walk_pan_source
from .extraction.extractor import extract_typed, registered_typed_collections, registered_typed_domains
from .extraction.panorama import extract_panorama_scopes
from .extraction.registry import PANSectionSpec, match_section_spec
from .sanitization import sanitize_panos_element, sanitize_panos_value
from .xml_loader import load_pan_source, reject_unsafe_xml_declarations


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
            values[child.tag] = [
                sanitize_panos_value(item.tag, item.get("name") or (item.text or "").strip())
                for item in child
            ]
    return values


def _inventory_record(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
) -> PANSourceRecord:
    record = PANSourceRecord(
        kind=path[-2] if len(path) > 1 else "entry",
        source_path="/".join(path),
        name=element.get("name"),
        scope=context.scope,
        rulebase_position=context.rulebase_position,
        values=_record_value(element),
        source_order=source_order,
        source_ancestry=context.source_ancestry,
    )
    record._retain_source_element(element)
    return record


def _inventory_unsupported_branch(
    element: ET.Element,
    path: tuple[str, ...],
    context: PANWalkContext,
    source_order: int,
) -> PANSourceRecord:
    record = PANSourceRecord(
        kind=element.tag,
        source_path="/".join(path),
        name=element.get("name"),
        scope=context.scope,
        rulebase_position=context.rulebase_position,
        values=_record_value(element),
        source_order=source_order,
        source_ancestry=context.source_ancestry,
    )
    record._retain_source_element(element)
    return record


class _ExtractionState:
    """Shared state and dispatcher used by both streaming and DOM extraction."""

    def __init__(self) -> None:
        self.scopes: list[PANSourceScope] = []
        self.seen_scope_ids: set[str] = set()
        self.previous_scope: PANSourceScope | None = None
        self.unknown_paths: list[str] = []
        self.extraction_issues: list[PANExtractionIssue] = []
        self.typed: dict[str, list[object]] = {
            collection: [] for collection in registered_typed_collections()
        }
        self.typed_slots: dict[str, list[int]] = {
            collection: [] for collection in self.typed
        }
        self.typed_domains: frozenset[str] = registered_typed_domains()

    def record_scope(self, scope: PANSourceScope | None) -> None:
        if scope is not self.previous_scope:
            self.previous_scope = scope
            if scope is not None:
                scope_id = pan_scope_identity(scope)
                if scope_id not in self.seen_scope_ids:
                    self.seen_scope_ids.add(scope_id)
                    self.scopes.append(scope)

    def dispatch_typed(
        self,
        element: ET.Element,
        path: tuple[str, ...],
        context: PANWalkContext,
        source_order: int,
        spec: PANSectionSpec | None,
        record: PANSourceRecord | None,
    ) -> None:
        try:
            result = extract_typed(element, path, context, source_order, spec=spec)
        except Exception as error:
            # Inventory is source evidence; a typed-model defect must not make
            # the source disappear or prevent the remaining tree from loading.
            self.unknown_paths.append("/".join(path))
            self.extraction_issues.append(
                PANExtractionIssue(
                    source_path="/".join(path),
                    source_name=element.get("name"),
                    source_order=source_order,
                    scope=context.scope,
                    domain=spec.section_id if spec else None,
                    exception_type=type(error).__name__,
                    message=sanitize_raw_text(str(error))[:500],
                )
            )
            if record is not None:
                record.unsupported = True
            return
        if result is not None:
            collection, model = result
            self.typed[collection].append(model)
            self.typed_slots[collection].append(source_order)

    def finalize(
        self,
        *,
        hostname: str | None,
        source_version: str | None,
        detail_version: str | None,
        records: list[PANSourceRecord],
    ) -> PANOSConfig:
        for collection, orders in self.typed_slots.items():
            if len(orders) > 1 and any(orders[i] > orders[i + 1] for i in range(len(orders) - 1)):
                paired = sorted(zip(orders, self.typed[collection]), key=lambda item: item[0])
                self.typed[collection] = [item[1] for item in paired]
        self.typed["panorama_scopes"] = extract_panorama_scopes(records)
        return PANOSConfig(
            hostname=hostname,
            source_version=source_version,
            detail_version=detail_version,
            scopes=self.scopes,
            **compose_panos_domains(self.typed),
            source_inventory=records,
            unknown_paths=self.unknown_paths,
            extraction_issues=self.extraction_issues,
        )


def _compact_records_and_remap(
    records: list[PANSourceRecord | None],
    state: _ExtractionState,
) -> list[PANSourceRecord]:
    if not any(r is None for r in records):
        return [r for r in records if r is not None]

    final_records: list[PANSourceRecord] = []
    order_remap: dict[int, int] = {}
    for old_idx, rec in enumerate(records, start=1):
        if rec is not None:
            new_order = len(final_records) + 1
            order_remap[old_idx] = new_order
            if rec.source_order != new_order:
                rec.source_order = new_order
            final_records.append(rec)

    def _remap_nested(obj: object) -> None:
        if isinstance(obj, list):
            for item in obj:
                _remap_nested(item)
            return
        fields = getattr(type(obj), "model_fields", None)
        if not fields:
            return
        if "source_order" in fields:
            old_so = getattr(obj, "source_order", None)
            if old_so is not None and old_so in order_remap:
                object.__setattr__(obj, "source_order", order_remap[old_so])
        for fname in fields:
            val = getattr(obj, fname)
            if isinstance(val, list) or getattr(type(val), "model_fields", None):
                _remap_nested(val)

    for models in state.typed.values():
        _remap_nested(models)
    _remap_nested(state.extraction_issues)
    return final_records


def _build_panos_config_streaming(
    content: str,
    *,
    metrics: SourceReportMetrics | None = None,
) -> PANOSConfig:
    reject_unsafe_xml_declarations(content)
    cleaned = content.strip()
    if not cleaned:
        raise ValueError("Empty configuration input.")

    started_parse = perf_counter() if metrics is not None else None
    sanitize_elapsed = 0.0
    raw_bytes = cleaned.encode("utf-8")

    state = _ExtractionState()
    records: list[PANSourceRecord | None] = []
    preserved_branch_paths: set[tuple[str, ...]] = set()

    root_tag: str | None = None
    config_root: ET.Element | None = None
    source_version: str | None = None
    detail_version: str | None = None
    in_config = False
    path_stack: list[str] = []
    ctx_stack: list[PANWalkContext] = []
    child_counts: list[int] = []
    has_entry_stack: list[bool] = []
    # Stack of pending nodes: (element, path, context, spec, has_record, record_idx, source_order, skip_subtree, pushed_record_depth, reserved_unsupported)
    node_stack: list[tuple[ET.Element, tuple[str, ...], PANWalkContext, Any, bool, int | None, int, bool, bool, bool]] = []
    active_record_depth = 0
    unsupported_candidate_depth = 0

    hostname_candidates: list[str] = []
    device_entry_count = 0
    device_hostname: str | None = None

    try:
        for event, elem in ET.iterparse(io.BytesIO(raw_bytes), events=("start", "end")):
            if event == "start":
                if root_tag is None:
                    root_tag = elem.tag
                    if root_tag == "config":
                        in_config = True
                        config_root = elem
                        source_version = elem.get("version")
                        detail_version = (elem.get("detail-version") or "").strip() or None
                    elif root_tag != "response":
                        raise ValueError(
                            f"Unsupported XML format: expected root element '<config>', found '<{root_tag}>'."
                        )
                elif not in_config and root_tag == "response":
                    if elem.tag == "config" and len(path_stack) == 1 and path_stack[0] == "result":
                        in_config = True
                        config_root = elem
                        source_version = elem.get("version")
                        detail_version = (elem.get("detail-version") or "").strip() or None
                        path_stack.clear()
                    else:
                        path_stack.append(elem.tag)
                        continue

                if not in_config:
                    continue

                parent_path = tuple(path_stack)
                current_path = parent_path + (elem.tag,)
                parent_ctx = ctx_stack[-1] if ctx_stack else PANWalkContext()
                cidx = child_counts[-1] if child_counts else 0
                if child_counts:
                    child_counts[-1] = cidx + 1

                current_ctx = transition_context(elem, parent_path, parent_ctx, cidx)
                path_stack.append(elem.tag)
                ctx_stack.append(current_ctx)
                child_counts.append(0)
                has_entry_stack.append(False)
                if elem.tag == "entry":
                    for i in range(len(has_entry_stack) - 1):
                        has_entry_stack[i] = True

                if current_path == ("config", "devices", "entry"):
                    device_entry_count += 1

                state.record_scope(current_ctx.scope)

                skip_subtree = bool(
                    preserved_branch_paths
                    and any(current_path[:i] in preserved_branch_paths for i in range(1, len(current_path)))
                )
                if skip_subtree:
                    node_stack.append((elem, current_path, current_ctx, None, False, None, 0, True, False, False))
                    continue

                spec = match_section_spec(current_path)
                has_record = elem.tag == "entry" or (spec is not None and spec.section_id in state.typed_domains)
                reserved_unsupported = (
                    not has_record
                    and spec is None
                    and unsupported_candidate_depth == 0
                    and current_path[-1] not in _EXCLUDED_UNSUPPORTED_ROOTS
                    and "entry" not in current_path[:-1]
                )
                pushed_depth = has_record or (spec is not None) or reserved_unsupported
                if pushed_depth:
                    active_record_depth += 1
                if reserved_unsupported:
                    unsupported_candidate_depth += 1
                rec_idx: int | None = None
                if has_record or reserved_unsupported:
                    rec_idx = len(records)
                    records.append(None)
                    source_order = len(records)
                else:
                    source_order = len(records) + 1

                node_stack.append(
                    (elem, current_path, current_ctx, spec, has_record, rec_idx, source_order, False, pushed_depth, reserved_unsupported)
                )
            else:
                if not in_config:
                    if root_tag == "response" and path_stack:
                        path_stack.pop()
                    continue

                (
                    elem_node,
                    current_path,
                    current_ctx,
                    spec,
                    has_record,
                    rec_idx,
                    source_order,
                    skip_subtree,
                    pushed_depth,
                    reserved_unsupported,
                ) = node_stack.pop()
                has_descendant_entry = has_entry_stack.pop()
                child_counts.pop()
                ctx_stack.pop()
                path_stack.pop()

                # Update device-group parent_device_group once <parent-dg> completes
                if current_path[-2:] == ("entry", "parent-dg") and len(current_path) >= 3 and current_path[-3] == "device-group":
                    dg_text = (elem_node.text or "").strip() or None
                    if ctx_stack and ctx_stack[-1].scope is not None:
                        parent_ctx = ctx_stack[-1]
                        new_scope = parent_ctx.scope.model_copy(update={"parent_device_group": dg_text})
                        ctx_stack[-1] = replace(parent_ctx, parent_device_group=dg_text, scope=new_scope)
                        if node_stack:
                            n = node_stack[-1]
                            node_stack[-1] = (n[0], n[1], ctx_stack[-1], n[3], n[4], n[5], n[6], n[7], n[8], n[9])

                if current_path == ("config", "devices", "entry", "deviceconfig", "system", "hostname") and device_entry_count == 1:
                    if elem_node.text and elem_node.text.strip():
                        device_hostname = elem_node.text.strip()
                elif current_path in {("config", "deviceconfig", "system", "hostname"), ("config", "system", "hostname")}:
                    if elem_node.text and elem_node.text.strip():
                        hostname_candidates.append(elem_node.text.strip())

                if skip_subtree:
                    if active_record_depth == 0:
                        elem_node.clear()
                    if not path_stack:
                        in_config = False
                    continue

                retained = False
                record: PANSourceRecord | None = None
                if has_record and rec_idx is not None:
                    t_san = perf_counter() if metrics is not None else 0.0
                    sanitize_panos_element(elem_node, ancestors=current_path[:-1])
                    if metrics is not None:
                        sanitize_elapsed += perf_counter() - t_san
                    builder = _inventory_record if elem_node.tag == "entry" else _inventory_unsupported_branch
                    record = builder(elem_node, current_path, current_ctx, source_order)
                    records[rec_idx] = record
                    retained = True
                elif spec is None:
                    if reserved_unsupported:
                        unsupported_candidate_depth -= 1
                        if not has_descendant_entry and rec_idx is not None:
                            t_san = perf_counter() if metrics is not None else 0.0
                            sanitize_panos_element(elem_node, ancestors=current_path[:-1])
                            if metrics is not None:
                                sanitize_elapsed += perf_counter() - t_san
                            records[rec_idx] = _inventory_unsupported_branch(elem_node, current_path, current_ctx, source_order)
                            retained = True
                    if pushed_depth:
                        active_record_depth -= 1
                    if not retained and active_record_depth == 0:
                        elem_node.clear()
                    if not path_stack:
                        in_config = False
                    continue

                state.dispatch_typed(elem_node, current_path, current_ctx, source_order, spec, record)

                if pushed_depth:
                    active_record_depth -= 1
                if not retained and active_record_depth == 0:
                    elem_node.clear()
                if not path_stack:
                    in_config = False
    except ET.ParseError as error:
        if cleaned.startswith("set "):
            raise ValueError(
                "PAN-OS CLI 'set' format is not supported. Please provide XML configuration."
            ) from error
        raise ValueError(f"Malformed XML input: {error}") from error

    if root_tag == "response" and config_root is None:
        raise ValueError("Unsupported PAN-OS XML response: missing response/result/config.")
    if config_root is None:
        raise ValueError("Empty configuration input.")

    hostname = device_hostname if device_entry_count == 1 else (
        hostname_candidates[0] if device_entry_count == 0 and len(hostname_candidates) == 1 else None
    )
    final_records = _compact_records_and_remap(records, state)
    if metrics is not None and started_parse is not None:
        total_ms = (perf_counter() - started_parse) * 1000
        sanitize_ms = sanitize_elapsed * 1000
        metrics.add("source.parse", 0.0)
        metrics.add("source.sanitize", sanitize_ms)
        metrics.add("source.extract_inventory", max(0.0, total_ms - sanitize_ms))

    return state.finalize(
        hostname=hostname,
        source_version=source_version,
        detail_version=detail_version,
        records=final_records,
    )


def _build_panos_config_dom(
    content: str,
    *,
    metrics: SourceReportMetrics | None = None,
) -> PANOSConfig:
    started = perf_counter() if metrics is not None else None
    source = load_pan_source(content)
    if metrics is not None and started is not None:
        metrics.add("source.parse", (perf_counter() - started) * 1000)
        started = perf_counter()
    sanitize_panos_element(source.root)
    if metrics is not None and started is not None:
        metrics.add("source.sanitize", (perf_counter() - started) * 1000)

    state = _ExtractionState()
    records: list[PANSourceRecord] = []
    preserved_branch_paths: set[tuple[str, ...]] = set()
    started = perf_counter() if metrics is not None else None

    for element, path, context in walk_pan_source(source.root):
        state.record_scope(context.scope)
        if preserved_branch_paths and any(path[:i] in preserved_branch_paths for i in range(1, len(path))):
            continue
        spec = match_section_spec(path)
        has_record = element.tag == "entry" or (spec is not None and spec.section_id in state.typed_domains)
        record: PANSourceRecord | None = None
        if has_record:
            record_builder = _inventory_record if element.tag == "entry" else _inventory_unsupported_branch
            record = record_builder(element, path, context, len(records) + 1)
            records.append(record)
            source_order = len(records)
        elif spec is None:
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

        state.dispatch_typed(element, path, context, source_order, spec, record)

    config = state.finalize(
        hostname=source.hostname,
        source_version=source.source_version,
        detail_version=source.detail_version,
        records=records,
    )
    if metrics is not None and started is not None:
        metrics.add("source.extract_inventory", (perf_counter() - started) * 1000)
    return config


def build_panos_config(
    content: str,
    *,
    metrics: SourceReportMetrics | None = None,
    streaming: bool = True,
) -> PANOSConfig:
    """Parse, sanitize, inventory, and extract a PAN-OS XML configuration."""
    if streaming:
        return _build_panos_config_streaming(content, metrics=metrics)
    return _build_panos_config_dom(content, metrics=metrics)
