from __future__ import annotations

from collections import defaultdict
from functools import cached_property, lru_cache
from fwmigrate.source_reporting.engineer_excel import ENGINEER_HEADERS, configure_engineer_sheet, finish_source_links, remember_source_link, style_severity
from itertools import chain
from pathlib import Path
from time import perf_counter
from typing import Any, BinaryIO, Iterable, Mapping, Sequence

from fwmigrate.analysis.maintenance.lifecycle import evaluate_fortigate_lifecycle
from fwmigrate.source_reporting.excel_style import check_report_dimensions, REPORT_BODY_NOTE, excel_safe_value, report_cell_value, append_readable_report_row, style_report_header, write_report_summary
from fwmigrate.source_reporting.fast_xlsx import FastCell, FastWorksheet, _fast_xlsx_native
from fwmigrate.source_reporting.lifecycle import build_fortigate_lifecycle_excel_rows

from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from fwmigrate.source_reporting import ExcelExportProfile
from fwmigrate.source_reporting.metrics import ExcelExportMetrics
from fwmigrate.source_reporting.collection_excel import collection_summary, write_collection_evidence

from ..derived import DerivedViews, build_derived_views
from ..report_values import fctems_inventory_counts
from ..extraction.result import ExtractionResult
from ..extraction.source_inventory import SourceObjectRecord
from ..extraction.coverage import (
    build_typed_source_identity_index,
    build_typed_source_inventory,
    supports_path,
)
from ..section_registry import registered_sections
from ..validation.index import ValidationIssueIndex
from ..validation.models import ValidationIssue, ValidationResult
from .excel_schema import (
    HIDDEN_COLUMNS_BY_DEFAULT,
    SHEET_HEADERS,
    SHEET_ORDER,
)
from .excel_common import (
    _POLICY_ACTION_NOTE,
    _VISIBLE_MODEL_FIELDS_BY_SHEET as _VISIBLE_MODEL_FIELDS_BY_SHEET,
    _additional_source_settings as _additional_source_settings,
    _additional_settings as _additional_settings,
    _build_additional_settings as _build_additional_settings,
    _excel_safe as _excel_safe,
    _excel_value,
    _interface_source_values as _interface_source_values,
    _lookup_source_header as _lookup_source_header,
    _model_rows as _model_rows,
    _normalize_key,
    _normalized_source_values as _normalized_source_values,
    _overlay_safe_raw as _overlay_safe_raw,
)
from .excel_rows import (
    _iter_fortigate_source_inventory_rows,
    rows_for_sheet as _rows_for_sheet,
)


_TITLE_FILL = PatternFill("solid", fgColor="17324D")
_REVIEW_FILL = PatternFill("solid", fgColor="FEF3C7")
_ERROR_FILL = PatternFill("solid", fgColor="FEE2E2")
_WHITE_FONT = Font(color="FFFFFF", bold=True)
_TITLE_FONT = Font(color="FFFFFF", bold=True, size=14)
_MUTED_FONT = Font(color="667085", italic=True, size=9)
_LINK_FONT = Font(color="0563C1", underline="single")

_COLUMN_WIDTHS_BY_HEADER = {
    "Name": 28,
    "Description": 40,
    "Comments": 40,
    "VDOM": 18,
    "VDOMs": 28,
    "Interface": 24,
    "Interfaces": 32,
    "Members": 40,
    "Source Addresses": 36,
    "Destination Addresses": 36,
    "Services": 36,
    "Analysis Status": 20,
    "Review Reasons": 45,
    "Additional Settings": 50,
}
_COLUMN_WIDTH_OVERRIDES_BY_SHEET = {
    "Administrators": {"IPv4 Trusted Hosts": 36, "VDOMs": 28},
    "Policies": {"Source Interface": 32, "Destination Interface": 32},
}
_DEFAULT_COLUMN_WIDTH = 22
_SOURCE_INVENTORY_WIDTHS = {
    "Domain": 24,
    "VDOM": 14,
    "Scope Type": 14,
    "Source Path": 34,
    "Object": 32,
    "Parent / Subsection": 32,
    "Operation": 12,
    "Setting": 36,
    "Value": 60,
    "Primitive Registration": 20,
    "Extraction Status": 18,
    "Raw Extra Entries": 18,
    "CLI Scope": 14,
    "CLI Path": 50,
    "Line Start": 12,
    "Line End": 12,
}

_FAST_REQUIRED_SHEETS = frozenset({"Review Required", "Review Summary"})
_FAST_EXCLUDED_SHEETS = frozenset({"FortiGate Source Inventory", "Extraction Coverage"})
_IPV6_COLUMNS_BY_SHEET: dict[str, tuple[str, ...]] = {
    "Policies": (
        "Source IPv6 Addresses",
        "Source IPv6 Address Negate",
        "Destination IPv6 Addresses",
        "Destination IPv6 Address Negate",
    ),
    "NAT Rules": ("Source IPv6 Addresses", "Destination IPv6 Addresses"),
    "VPN Phase 2": ("Source Range IPv6", "Destination Range IPv6"),
    "Policy IPsec Phase 2": ("Source Range IPv6", "Destination Range IPv6"),
    "SSL VPN Portals": ("IPv6 Tunnel Mode", "IPv6 Pools"),
}


def _sheet_has_ipv6_data(sheet_name: str, context: _ExcelContext) -> bool:
    if not context.ipv6_explicit:
        return False
    config = context.config
    if sheet_name in {"Policies", "NAT Rules"}:
        return any(
            p.srcaddr6 or p.dstaddr6 or p.srcaddr6_negate is not None or p.dstaddr6_negate is not None
            for p in config.policies
        )
    if sheet_name == "VPN Phase 2":
        return any(
            item.source_range6 or item.destination_range6 or item.source_ranges6 or item.destination_ranges6
            for item in context.derived.vpn.phase2
            if item.vpn_type == "route-based"
        )
    if sheet_name == "Policy IPsec Phase 2":
        return any(
            item.source_range6 or item.destination_range6 or item.source_ranges6 or item.destination_ranges6
            for item in context.derived.vpn.phase2
            if item.vpn_type == "policy-based"
        )
    if sheet_name == "SSL VPN Portals":
        return any(p.ipv6_tunnel_mode is not None or p.ipv6_pools for p in config.ssl_vpn_portals)
    return True


def _hidden_headers_for_sheet(sheet_name: str, context: _ExcelContext) -> set[str]:
    hidden = set(HIDDEN_COLUMNS_BY_DEFAULT.get(sheet_name, ()))
    if sheet_name in _IPV6_COLUMNS_BY_SHEET and not _sheet_has_ipv6_data(sheet_name, context):
        hidden.update(_IPV6_COLUMNS_BY_SHEET[sheet_name])
    return hidden


def _back_to_summary_cell(sheet) -> WriteOnlyCell:
    cell = _fast_cell(
        sheet,
        "Back to Summary",
        font=_LINK_FONT,
        alignment=Alignment(horizontal="right"),
    )
    cell.hyperlink = "#'Summary'!A1"
    return cell




def export_excel(
    *,
    extracted: ExtractionResult,
    validation: ValidationResult,
    output: BinaryIO | Path | str,
    derived: DerivedViews | None = None,
    profile: ExcelExportProfile | str = ExcelExportProfile.FULL,
    source_name: str | None = None,
    metrics: ExcelExportMetrics | None = None,
    collection_status: str | None = None,
    collection_parts: Iterable[Mapping[str, Any]] = (),
    collection_warnings: Iterable[str] = (),
) -> None:
    """Write the FortiGate configuration report."""

    profile = ExcelExportProfile(profile)
    derived = derived or build_derived_views(extracted.config, source_metadata=extracted.source_metadata)

    excel_started = perf_counter()
    context_started = perf_counter()
    context = _ExcelContext(
        extracted=extracted,
        derived=derived,
        validation=validation,
        profile=profile,
        source_name=source_name,
        collection_status=collection_status,
    )
    if metrics is not None and profile is ExcelExportProfile.FAST:
        metrics.add_stage("excel_context", (perf_counter() - context_started) * 1000)

    with report_workbook(new_report_workbook(write_only=True)) as workbook:
        build_started = perf_counter()
        workbook = _build_workbook(
            context,
            workbook=workbook,
            metrics=metrics if profile is ExcelExportProfile.FAST else None,
        )
        if metrics is not None and profile is ExcelExportProfile.FAST:
            metrics.add_stage("workbook_build", (perf_counter() - build_started) * 1000)
        write_collection_evidence(workbook, collection_status, collection_parts, collection_warnings)
        if isinstance(output, (str, Path)):
            path = Path(output)
            path.parent.mkdir(parents=True, exist_ok=True)
            save_target = path
        else:
            save_target = output

        save_started = perf_counter()
        save_report_workbook(workbook, save_target)
        if metrics is not None and profile is ExcelExportProfile.FAST:
            metrics.add_stage("workbook_save", (perf_counter() - save_started) * 1000)
            metrics.add_stage("excel_total", (perf_counter() - excel_started) * 1000)


class _ExcelContext:
    def __init__(
        self,
        *,
        extracted: ExtractionResult,
        derived: DerivedViews,
        validation: ValidationResult,
        profile: ExcelExportProfile,
        source_name: str | None,
        collection_status: str | None = None,
    ) -> None:
        self.extracted = extracted
        self.config = extracted.config
        self.interface_cli_vdom = {
            (item.vdom, item.name): item.cli_vdom for item in self.config.interfaces
        }
        self.derived = derived
        self.validation = validation
        self.profile = profile
        self.source_name = source_name or ""
        self.collection_status = collection_status
        self.source_by_path: dict[str, list[SourceObjectRecord]] = defaultdict(list)
        self.source_by_identity: dict[tuple[str, str, str | None], list[SourceObjectRecord]] = defaultdict(list)
        self.nested_source_by_parent: dict[tuple[str, str, str | None], list[SourceObjectRecord]] = defaultdict(list)
        vdoms: set[str] = set()
        ipv6_explicit = False

        for record in extracted.source_objects:
            self.source_by_path[record.source_path].append(record)
            if record.vdom is not None:
                vdoms.add(record.vdom)
            self.source_by_identity[(record.vdom, record.source_path, record.object_name)].append(record)
            if record.source_path.startswith("system interface "):
                parent = record.parent_objects[0] if record.parent_objects else None
                self.nested_source_by_parent[(record.vdom, "system interface", parent)].append(record)
            if not ipv6_explicit:
                ipv6_explicit = record.source_path.startswith((
                    "firewall address6", "firewall addrgrp6", "firewall ippool6",
                    "firewall vip6", "firewall vipgrp6", "router static6",
                )) or (
                    "6" in record.source_path
                    and any("ipv6" in _normalize_key(key) or "ip6" in _normalize_key(key) for key in record.source_path.split())
                ) or any(
                    "6" in key and ("ipv6" in _normalize_key(key) or "ip6" in _normalize_key(key))
                    for key in record.values
                )

        self.source_paths = frozenset(self.source_by_path)
        self.vdoms = frozenset(vdoms)
        self.registered_sections = frozenset(registered_sections())
        self._typed_source_inventory = None
        self._typed_source_identity_index = None
        self.source_only_counts = {
            path: len(records)
            for path, records in self.source_by_path.items()
            if not supports_path(path)
        }
        self.ipv6_explicit = ipv6_explicit

        self.validation_index = ValidationIssueIndex(validation)
        self._issues_cache: dict[
            tuple[str, tuple[str, ...], tuple[str, ...]],
            tuple[ValidationIssue, ...],
        ] = {}
        self._interface_safe_source_cache: dict[tuple[str, str], dict[str, Any]] = {}

    @cached_property
    def engineer_audit(self):
        from ..security_audit import build_fortigate_security_audit
        return build_fortigate_security_audit(self.config, self.derived, metadata=self.extracted.source_metadata)

    @property
    def typed_source_inventory(self):
        if self._typed_source_inventory is None:
            self._typed_source_inventory = build_typed_source_inventory(self.config)
        return self._typed_source_inventory

    @property
    def typed_source_identity_index(self):
        if self._typed_source_identity_index is None:
            self._typed_source_identity_index = build_typed_source_identity_index(
                self.typed_source_inventory
            )
        return self._typed_source_identity_index

    def issues_for(
        self,
        *,
        vdom: str,
        names: Iterable[Any],
        domains: Iterable[str] | None = None,
    ) -> tuple[ValidationIssue, ...]:
        if not self.validation.issues:
            return ()
        vdom = str(vdom or "")
        names = tuple(
            dict.fromkeys(
                str(name)
                for name in names
                if name not in (None, "")
            )
        )
        domains = tuple(sorted(set(domains or ())))
        cache_key = (vdom, names, domains)
        cached = self._issues_cache.get(cache_key)
        if cached is not None:
            return cached

        found: list[ValidationIssue] = []
        seen: set[tuple[str, str, str]] = set()

        for issue in self.validation_index.issues_for(
            vdom,
            names,
            domains,
        ):
            key = (issue.domain, issue.field or "", issue.message)
            if key in seen:
                continue
            seen.add(key)
            found.append(issue)

        result = tuple(found)
        if result:
            self._issues_cache[cache_key] = result
        return result


def _build_workbook(
    context: _ExcelContext,
    *,
    metrics: ExcelExportMetrics | None = None,
    workbook: Workbook | None = None,
) -> Workbook:
    if context.profile is ExcelExportProfile.FAST:
        return _build_fast_workbook(context, metrics=metrics, workbook=workbook)

    workbook = workbook if workbook is not None else new_report_workbook(write_only=True)
    if not workbook.write_only and workbook.active is not None:
        workbook.remove(workbook.active)

    order = list(SHEET_ORDER)

    for sheet_name in order:
        if sheet_name == "Summary":
            workbook.create_sheet("Summary")
        elif sheet_name == "FortiGate Source Inventory":
            _write_source_inventory_sheet(workbook, context)
        else:
            headers = list(SHEET_HEADERS[sheet_name])
            _write_table_sheet(
                workbook,
                sheet_name,
                headers,
                _rows_for_sheet(sheet_name, context, headers),
                context=context,
            )

    finish_source_links(workbook)
    _build_summary(workbook, context, order)
    return workbook


def _build_fast_workbook(
    context: _ExcelContext,
    *,
    metrics: ExcelExportMetrics | None = None,
    workbook: Workbook | None = None,
) -> Workbook:
    workbook = workbook if workbook is not None else new_report_workbook(write_only=True)
    workbook.create_sheet("Summary")
    no_rows = object()
    other_sheet_total = 0.0
    measured_sheets: set[str] = set()
    measured_names = {
        "Addresses", "Policies", "Interfaces", "NAT Rules", "Routes", "VPN Tunnels"
    }

    for sheet_name in SHEET_ORDER:
        if sheet_name == "Summary" or sheet_name in _FAST_EXCLUDED_SHEETS:
            continue

        sheet_started = perf_counter()
        headers = SHEET_HEADERS[sheet_name]
        rows = iter(_rows_for_sheet(sheet_name, context, headers))

        first = next(rows, no_rows)
        if first is no_rows and sheet_name not in _FAST_REQUIRED_SHEETS:
            sheet_elapsed = (perf_counter() - sheet_started) * 1000
            if metrics is not None and sheet_name in measured_names:
                metrics.add_sheet(sheet_name, 0, len(headers), sheet_elapsed)
                measured_sheets.add(sheet_name)
            if sheet_name not in measured_names:
                other_sheet_total += sheet_elapsed
            continue

        row_count = _write_table_sheet_fast(
            workbook,
            sheet_name,
            headers,
            () if first is no_rows else chain((first,), rows),
            context=context,
        )
        sheet_elapsed = (perf_counter() - sheet_started) * 1000
        if metrics is not None:
            metrics.add_sheet(sheet_name, row_count, len(headers), sheet_elapsed)
            measured_sheets.add(sheet_name)
        if sheet_name not in measured_names:
            other_sheet_total += sheet_elapsed

    if metrics is not None:
        for sheet_name in ("Addresses", "Policies", "Interfaces", "NAT Rules", "Routes", "VPN Tunnels"):
            if sheet_name not in measured_sheets:
                metrics.add_sheet(sheet_name, 0, len(SHEET_HEADERS[sheet_name]), 0.0)
        metrics.add_stage("other_sheet_total", other_sheet_total)

    summary_started = perf_counter()
    finish_source_links(workbook)
    _write_fast_summary(workbook, context)
    if metrics is not None:
        metrics.add_stage("fast_summary", (perf_counter() - summary_started) * 1000)
    return workbook


_TITLE_ALIGNMENT = Alignment(vertical="center")
_BODY_ALIGNMENT = Alignment(wrap_text=True, vertical="top")


def _fast_cell(
    sheet,
    value: Any,
    *,
    font: Font | None = None,
    fill: PatternFill | None = None,
    alignment: Alignment | None = None,
) -> WriteOnlyCell | FastCell:
    if isinstance(sheet, FastWorksheet):
        return FastCell(value, font=font, fill=fill, alignment=alignment)
    cell = WriteOnlyCell(sheet, value)
    if font is not None:
        cell.font = font
    if fill is not None:
        cell.fill = fill
    if alignment is not None:
        cell.alignment = alignment
    return cell


def _write_fast_summary(workbook: Workbook, context: _ExcelContext) -> None:
    _build_summary(workbook, context, workbook.sheetnames)


def _build_summary(
    workbook: Workbook,
    context: _ExcelContext,
    order: Sequence[str],
) -> None:
    counts = _inventory_counts(context)
    covered = {target for _, _, target in counts}
    counts.extend((sheet.title, max(0, sheet._row_num - 3), sheet.title)
                  for sheet in workbook.worksheets if isinstance(sheet, FastWorksheet)
                  and sheet.title != "Summary" and sheet.title not in covered)
    coverage_labels = {"Review Required", "Review Summary", "Source-only Sections",
                       "Unresolved References", "Extraction Coverage", "FortiGate Source Inventory"}
    meta = context.extracted.source_metadata
    lifecycle_result = evaluate_fortigate_lifecycle(
        meta.hardware_model,
        meta.fortios_version,
        serial_raw=meta.serial_number,
        cache_only=True,
    )
    write_report_summary(
        workbook["Summary"], title="FortiGate Configuration Report", engineer_layout=True,
        metadata=(("Hostname", _hostname(context)),
                  ("Serial Number", meta.serial_number),
                  ("FortiOS Version", meta.fortios_version),
                  ("VDOMs", "\n".join(_vdoms(context)) or None),
                  ("Source File", context.source_name or None)),
        profile=context.profile.value.upper(),
        validation=(("Errors", len(context.validation.errors)),
                    ("Warnings", len(context.validation.warnings)),
                    ("Unresolved References", len(context.derived.broken_references))),
        inventory=(item for item in counts if item[0] not in coverage_labels),
        coverage=(("Source Sections Found", len(context.source_paths)),
                  ("Empty FortiClient EMS Slots", fctems_inventory_counts(context.config.fctems)["empty_slots"]),
                  *(item for item in counts if item[0] in coverage_labels),
                  *collection_summary(context.collection_status),
                  ("Export Limitations", (
                      "FAST export omits command-level Source Inventory and Extraction Coverage. "
                      "It is not a complete command-level source audit. Use FULL for traceability."
                      if context.profile is ExcelExportProfile.FAST else
                      "FULL includes command-level Source Inventory and Extraction Coverage."
                  ))),
        indicators=_migration_indicators(context),
        lifecycle=build_fortigate_lifecycle_excel_rows(lifecycle_result),
    )


def _write_table_sheet(
    workbook: Workbook,
    sheet_name: str,
    headers: Sequence[str],
    rows: Iterable[Mapping[str, Any]],
    *,
    context: _ExcelContext,
) -> None:
    if context.profile is ExcelExportProfile.FAST:
        _write_table_sheet_fast(workbook, sheet_name, headers, rows, context=context)
        return

    sheet = workbook.create_sheet(sheet_name)
    configure_engineer_sheet(sheet)
    sheet.sheet_view.showGridLines = True
    sheet.sheet_view.zoomScale = 90
    sheet.sheet_format.defaultRowHeight = 18
    sheet.row_dimensions[1].height = 24
    sheet.row_dimensions[3].height = 30

    max_col = max(len(headers), 1)
    hidden_headers = _hidden_headers_for_sheet(sheet_name, context)
    _apply_widths(sheet, headers, sheet_name=sheet_name)
    for column, header in enumerate(headers, start=1):
        if header in hidden_headers:
            sheet.column_dimensions[get_column_letter(column)].hidden = True
    sheet.freeze_panes = _freeze_pane(sheet_name, headers)

    last_col_letter = get_column_letter(max_col)
    if max_col > 1:
        sheet.merged_cells.add(f"A1:{last_col_letter}1")
    if max_col > 2:
        sheet.merged_cells.add(f"B2:{last_col_letter}2")

    no_rows = object()
    row_iter = iter(rows)
    first = next(row_iter, no_rows)
    has_rows = first is not no_rows

    title_cell = _fast_cell(
        sheet,
        sheet_name,
        font=_TITLE_FONT,
        fill=_TITLE_FILL,
        alignment=Alignment(vertical="center"),
    )
    sheet.append([title_cell, *([None] * (max_col - 1))])

    note_text = _sheet_note(sheet_name, 1 if has_rows else 0) + " " + REPORT_BODY_NOTE
    note_cell = _fast_cell(
        sheet,
        note_text,
        font=_MUTED_FONT,
        alignment=Alignment(wrap_text=True, vertical="top"),
    )
    sheet.append([_back_to_summary_cell(sheet), note_cell])

    header_cells = []
    for header in headers:
        cell = _fast_cell(sheet, header)
        style_report_header(cell)
        header_cells.append(cell)
    sheet.append(header_cells)

    first_detail_col = headers.index("First Detail") if sheet_name == "Review Summary" and "First Detail" in headers else -1
    raw_capture_col = (
        headers.index("Raw Capture Location")
        if sheet_name == "Unsupported" and context.profile is ExcelExportProfile.FULL and "Raw Capture Location" in headers
        else -1
    )
    row_count = 0
    for row in (() if not has_rows else chain((first,), row_iter)):
        row_count += 1
        row_number = row_count + 3
        check_report_dimensions(row_number, len(headers))
        values = [
            None if (raw := row.get(header)) is None
            else report_cell_value(sheet, row_number, column, _excel_value(raw))
            for column, header in enumerate(headers, 1)
        ]
        if first_detail_col >= 0 and row.get("First Detail"):
            target_sheet, target_cell = row["First Detail"].split("!", 1)
            link_cell = _fast_cell(sheet, "Open detail", font=_LINK_FONT, alignment=_BODY_ALIGNMENT)
            link_cell.hyperlink = f"#'{target_sheet}'!{target_cell}"
            values[first_detail_col] = link_cell
        elif raw_capture_col >= 0 and row.get("Raw Capture Location") == "FortiGate Source Inventory":
            link_cell = _fast_cell(sheet, values[raw_capture_col], font=_LINK_FONT, alignment=_BODY_ALIGNMENT)
            link_cell.hyperlink = "#'FortiGate Source Inventory'!A1"
            values[raw_capture_col] = link_cell
        style_severity(sheet, values, headers)
        remember_source_link(sheet, row_number, headers, row)
        outline = row.get("__outline_level__")
        if isinstance(outline, int) and outline > 0:
            sheet.row_dimensions[row_number].outlineLevel = min(outline, 7)
        append_readable_report_row(sheet, row_number, values)

    if row_count:
        sheet.auto_filter.ref = f"A3:{last_col_letter}{row_count + 3}"


def _write_table_sheet_fast(
    workbook: Workbook,
    sheet_name: str,
    headers: Sequence[str],
    rows: Iterable[Mapping[str, Any]],
    *,
    context: _ExcelContext,
) -> int:
    sheet = workbook.create_sheet(sheet_name)
    configure_engineer_sheet(sheet)
    sheet.sheet_view.showGridLines = True
    sheet.sheet_view.zoomScale = 90
    sheet.sheet_format.defaultRowHeight = 18
    sheet.row_dimensions[3].height = 30
    max_col = max(len(headers), 1)
    hidden_headers = _hidden_headers_for_sheet(sheet_name, context)
    sheet.freeze_panes = _freeze_pane(sheet_name, headers)
    _apply_widths(sheet, headers, wide=True)
    for column, header in enumerate(headers, start=1):
        if header in hidden_headers:
            sheet.column_dimensions[get_column_letter(column)].hidden = True
    sheet.append([
        _fast_cell(sheet, sheet_name, font=_TITLE_FONT, fill=_TITLE_FILL),
        *([None] * (max_col - 1)),
    ])
    sheet.append([_back_to_summary_cell(sheet), _fast_cell(sheet, _sheet_note(sheet_name, 1, profile=ExcelExportProfile.FAST), font=_MUTED_FONT)] if sheet_name in ENGINEER_HEADERS or sheet_name == "Central SNAT" else [_back_to_summary_cell(sheet), *([None] * (max_col - 1))])
    cells = []
    for header in headers:
        cell = WriteOnlyCell(sheet, header)
        style_report_header(cell)
        cells.append(cell)
    sheet.append(cells)

    first_detail_col = headers.index("First Detail") if sheet_name == "Review Summary" and "First Detail" in headers else -1
    severity_col = headers.index("Severity") if sheet_name == "Review Required" and "Severity" in headers else -1

    use_native_row = getattr(_fast_xlsx_native, "serialize_readable_row", None) is not None and isinstance(sheet, FastWorksheet)
    row_count = 0
    for row in rows:
        row_count += 1
        row_number = row_count + 3
        check_report_dimensions(row_number, len(headers))
        if use_native_row:
            values = []
            for column, header in enumerate(headers, 1):
                raw = row.get(header)
                if raw is None:
                    values.append(None)
                else:
                    val = _excel_value(raw)
                    if type(val) is str and len(val) >= 32700:
                        val = report_cell_value(sheet, row_number, column, val)
                    values.append(val)
        else:
            values = [
                None if (raw := row.get(header)) is None
                else report_cell_value(sheet, row_number, column, _excel_value(raw))
                for column, header in enumerate(headers, 1)
            ]
        if first_detail_col >= 0 and row.get("First Detail"):
            target_sheet, target_cell = row["First Detail"].split("!", 1)
            cell = _fast_cell(sheet, "Open detail", font=_LINK_FONT, alignment=_BODY_ALIGNMENT)
            cell.hyperlink = f"#'{target_sheet}'!{target_cell}"
            values[first_detail_col] = cell
        if severity_col >= 0:
            sev_val = excel_safe_value(values[severity_col]) if use_native_row else values[severity_col]
            severity = str(sev_val or "").lower()
            fill = _ERROR_FILL if severity == "error" else _REVIEW_FILL
            values[severity_col] = _fast_cell(sheet, sev_val, fill=fill, alignment=_BODY_ALIGNMENT)
        if severity_col < 0:
            style_severity(sheet, values, headers)
        remember_source_link(sheet, row_number, headers, row)
        append_readable_report_row(sheet, row_number, values, sanitize=use_native_row)

    if row_count:
        sheet.auto_filter.ref = f"A3:{get_column_letter(max_col)}{row_count + 3}"
    return row_count



def _write_source_inventory_sheet(
    workbook: Workbook,
    context: _ExcelContext,
    *,
    rows: Iterable[tuple[Any, ...]] | None = None,
) -> None:
    sheet_name = "FortiGate Source Inventory"
    headers = SHEET_HEADERS[sheet_name]
    sheet = workbook.create_sheet(sheet_name)
    configure_engineer_sheet(sheet)
    sheet.sheet_view.showGridLines = True
    sheet.sheet_view.zoomScale = 90
    sheet.sheet_format.defaultRowHeight = 18
    sheet.row_dimensions[1].height = 24
    sheet.row_dimensions[3].height = 30

    max_col = len(headers)
    for column, header in enumerate(headers, start=1):
        sheet.column_dimensions[get_column_letter(column)].width = _SOURCE_INVENTORY_WIDTHS[header]
    sheet.freeze_panes = "A4"

    last_col_letter = get_column_letter(max_col)
    sheet.merged_cells.add(f"A1:{last_col_letter}1")
    sheet.merged_cells.add(f"B2:{last_col_letter}2")

    title_cell = _fast_cell(
        sheet,
        sheet_name,
        font=_TITLE_FONT,
        fill=_TITLE_FILL,
        alignment=Alignment(vertical="center"),
    )
    sheet.append([title_cell, *([None] * (max_col - 1))])

    note_cell = _fast_cell(
        sheet,
        _sheet_note(sheet_name, 1, context.profile),
        font=_MUTED_FONT,
        alignment=Alignment(wrap_text=True, vertical="top"),
    )
    sheet.append([_back_to_summary_cell(sheet), note_cell])

    header_cells = []
    for header in headers:
        cell = _fast_cell(sheet, header)
        style_report_header(cell)
        header_cells.append(cell)
    sheet.append(header_cells)

    row_count = 0
    source_rows = rows if rows is not None else _iter_fortigate_source_inventory_rows(context)
    append = sheet.append
    # Adjacent command rows repeat short provenance fields. Long text needs
    # the normal per-cell path so overflow links retain the actual coordinates.
    safe_short_text = lru_cache(maxsize=256)(excel_safe_value)
    check_dims = check_report_dimensions
    for values in source_rows:
        row_number = row_count + 4
        check_dims(row_number, max_col)
        append([
            (safe_short_text(value) if len(value) <= 512 else report_cell_value(sheet, row_number, column, value))
            if isinstance(value, str) else value
            for column, value in enumerate(values, 1)
        ])
        row_count += 1

    sheet.auto_filter.ref = f"A3:{last_col_letter}{row_count + 3}"


def _add_back_link(sheet) -> None:
    if sheet.max_column <= 1:
        return

    cell = sheet.cell(2, sheet.max_column)
    cell.value = "Back to Summary"
    cell.hyperlink = "#'Summary'!A1"
    cell.font = _LINK_FONT
    cell.alignment = Alignment(horizontal="right")


def _apply_review_colors(
    sheet,
    headers: Sequence[str],
    row_count: int,
    *,
    fast: bool = False,
) -> None:
    if "Severity" not in headers:
        return

    severity_col = headers.index("Severity") + 1

    for row in range(4, row_count + 4):
        severity = str(sheet.cell(row, severity_col).value or "").lower()
        fill = _ERROR_FILL if severity == "error" else _REVIEW_FILL

        if fast:
            sheet.cell(row, severity_col).fill = fill
            continue

        for column in range(1, len(headers) + 1):
            sheet.cell(row, column).fill = fill


def _apply_widths(
    sheet,
    headers: Sequence[str],
    *,
    sheet_name: str | None = None,
    wide: bool = False,
) -> None:
    for index, header in enumerate(headers, start=1):
        if sheet_name is not None:
            width = (
                _COLUMN_WIDTH_OVERRIDES_BY_SHEET.get(sheet_name, {}).get(header)
                or _COLUMN_WIDTHS_BY_HEADER.get(header)
                or _DEFAULT_COLUMN_WIDTH
            )
        else:
            normalized = header.lower()
            if any(token in normalized for token in ("additional settings", "review reason", "raw capture", "notes")):
                width = 36
            elif any(token in normalized for token in ("description", "comment", "source path", "setting", "value")):
                width = 28
            elif any(token in normalized for token in ("members", "addresses", "interfaces", "services", "profiles", "references")):
                width = 26
            elif any(token in normalized for token in ("name", "object", "category", "status", "type")):
                width = 20
            elif "id" in normalized or "port" in normalized or "vlan" in normalized:
                width = 14
            else:
                width = 18
        if wide:
            width += 10

        sheet.column_dimensions[get_column_letter(index)].width = width


def _freeze_pane(sheet_name: str, headers: Sequence[str]) -> str:
    if sheet_name == "Interfaces":
        return "B4"
    if sheet_name == "Policies":
        return "D4"
    if len(headers) > 12:
        return "C4"
    return "A4"


def _sheet_note(
    sheet_name: str,
    row_count: int,
    profile: ExcelExportProfile = ExcelExportProfile.FULL,
) -> str:
    if sheet_name in ENGINEER_HEADERS:
        return "Derived configuration analysis only. No live health, reachability, or safe-deletion conclusion. Review the native worksheets for evidence."
    if sheet_name == "Central SNAT":
        return "Explicit ordered Central SNAT source rules; derived translation and review reasons come from the existing transform."
    if sheet_name == "FortiGate Source Inventory":
        if profile is ExcelExportProfile.FAST:
            return (
                f"{row_count} selected source row(s). FAST retains source-only, model-gap, "
                "raw-extra, and unsupported evidence; fully typed command duplication is omitted."
            )
        return (
            "Explicit FortiGate source commands retained for traceability. "
            "Extraction Status identifies whether the source section has "
            "dedicated typed extraction support."
        )

    if sheet_name == "Policies" and row_count:
        return (
            f"{row_count} record(s). {_POLICY_ACTION_NOTE} "
            "Policy Order is source sequence within the VDOM; Action Origin and Status Origin distinguish explicit values from FortiOS defaults. "
            "Other values are explicit source data unless identified as derived or analysis output."
        )

    if sheet_name in {"Services", "Service Groups"}:
        return "Native FortiGate source objects. Transformed services and groups appear in Derived Service Expansions."
    if sheet_name == "Derived Service Expansions":
        return "Derived FortiGate service transformation output. Generated identifies synthesized services and groups; native objects remain in Services and Service Groups."

    if sheet_name == "NAT Rules" and row_count:
        return f"{row_count} record(s). Derived policy NAT view, not a separate FortiGate source rulebase. SNAT Type, SNAT Address, and Egress Interfaces are derived reporting values."

    if row_count:
        return (
            f"{row_count} record(s). "
            "Values are explicit FortiGate source data unless the column is "
            "identified as derived or analysis output."
        )

    return "No matching explicit FortiGate source records were extracted."


def _inventory_counts(context: _ExcelContext) -> list[tuple[str, int, str]]:
    config = context.config
    source_only = context.source_only_counts
    ems = fctems_inventory_counts(config.fctems)
    counts = [
        ("Source Interfaces", len(config.interfaces), "Interfaces"),
        ("Zones", len(config.zones), "Zones"),
        ("Addresses", len(config.addresses), "Addresses"),
        ("Address Groups", len(config.address_groups), "Address Groups"),
        ("Explicit Service Objects", len(config.services), "Services"),
        ("Generated Service Rows", sum(bool(item.generated) for item in context.derived.services.services), "Derived Service Expansions"),
        ("Explicit Service Groups", len(config.service_groups), "Service Groups"),
        ("Generated Service Group Rows", sum(bool(item.generated) for item in context.derived.services.groups), "Derived Service Expansions"),
        ("Service Categories", len(config.service_categories), "Service Categories"),
        ("One-Time Schedules", len(config.one_time_schedules), "One-Time Schedules"),
        ("Recurring Schedules", len(config.recurring_schedules), "Recurring Schedules"),
        ("Schedule Groups", len(config.schedule_groups), "Schedule Groups"),
        ("Policies", len(config.policies), "Policies"),
        ("DoS Policy / Anomaly Rows", sum(max(1, len(item.anomalies)) for item in config.dos_policies), "DoS Policies"),
        ("Shaping Policies", len(config.shaping_policies), "Shaping Policies"),
        ("Referenced Internet Service Names", sum(len(item.internet_service_name or ()) + len(item.internet_service_src_name or ()) for item in config.policies), "Internet Service Names"),
        ("Security Policies", len(config.security_policies), "Security Policies"),
        ("NAT Rules", len(context.derived.nat), "NAT Rules"),
        ("Central SNAT", len(config.central_snat), "Central SNAT"),
        ("VPN Overview", len(context.engineer_audit["vpn_health"]), "VPN Overview"),
        ("Security Findings", len(context.engineer_audit["quick_audit"].get("findings", ())) + len(context.engineer_audit.get("inbound_nat_risks", ())), "Security Findings"),
        ("Object Hygiene", len(context.engineer_audit["hygiene"].get("unused_objects", ())), "Object Hygiene"),
        ("Public Exposure", len(context.engineer_audit["exposure"]), "Public Exposure"),
        ("IP Pools", len(config.ip_pools) + len(config.ip_pools6), "IP Pools"),
        ("Virtual IPs", len(config.vips) + len(config.vips6), "Virtual IPs"),
        ("Routes", len(config.static_routes), "Routes"),
        ("VPN Tunnels", len(config.ipsec_phase1), "VPN Tunnels"),
        ("DNS Domain Filter Tables", len(config.dns_domain_filter_tables), "DNS Domain Filter Tables"),
        ("DNS Domain Filter Entries", sum(len(item.entries) for item in config.dns_domain_filter_tables), "DNS Domain Filter Entries"),
        ("SSL-SSH Protocol Settings", sum(len(item.protocols) for item in config.ssl_ssh_profiles), "SSL-SSH Protocol Settings"),
        ("SSL-SSH Exemptions", sum(len(item.exemptions) for item in config.ssl_ssh_profiles), "SSL-SSH Exemptions"),
        ("DLP Profiles", len(config.dlp_profiles), "DLP Profiles"),
        ("DLP Dependencies", len(config.dlp_dependencies), "DLP Dependencies"),
        ("Automation Stitches", len(config.automation_stitches), "Automation Stitches"),
        ("Automation Triggers", len(config.automation_triggers), "Automation Triggers"),
        ("Automation Actions", len(config.automation_actions), "Automation Actions"),
        ("Policy IPsec Phase 1", len(config.ipsec_policy_phase1), "Policy IPsec Phase 1"),
        ("Policy IPsec Phase 2", len(config.ipsec_policy_phase2), "Policy IPsec Phase 2"),
        ("VPN Phase 2", len(config.ipsec_phase2), "VPN Phase 2"),
        ("Local Users", len(config.local_users), "Local Users"),
        ("DHCP Servers", len(config.dhcp_servers), "DHCP Servers"),
        ("SD-WAN Members", sum(len(item.members) for item in config.sdwans), "SD-WAN Members"),
        ("SD-WAN SLA Targets", sum(len(check.sla) for item in config.sdwans for check in item.health_checks), "SD-WAN SLA Targets"),
        ("SSL VPN Portals", len(config.ssl_vpn_portals), "SSL VPN Portals"),
        ("SSL VPN Realms", len(config.ssl_vpn_realms), "SSL VPN Realms"),
        ("SSL VPN Clients", len(config.ssl_vpn_clients), "SSL VPN Clients"),
        ("Administrators", len(config.administrators), "Administrators"),
        ("IPS Sensors", len(config.ips_sensors), "IPS Sensors"),
        ("External Resources", len(config.external_resources), "External Resources"),
        ("FortiClient EMS Entries", ems["reportable_entries"], "FortiClient EMS"),
        ("Review Required", len(context.validation.issues), "Review Required"),
        ("Source-only Sections", len(source_only), "Unsupported"),
    ]
    return counts


def _hostname(context: _ExcelContext) -> str | None:
    for record in context.source_by_path.get("system global", ()):
        for key, value in record.values.items():
            if _normalize_key(key) == "hostname":
                return value
    return None


def _migration_indicators(context: _ExcelContext) -> list[tuple[str, Any]]:
    config = context.config
    topology_issues = sum(
        len(item.issues)
        for item in (
            *context.derived.topology.interfaces,
            *context.derived.topology.vpns,
        )
    )
    nat_review_items = sum(
        issue.domain == "nat"
        for issue in context.validation.issues
    )
    dynamic_wan = any(
        (interface.mode or "").lower() in {"dhcp", "pppoe"}
        for interface in config.interfaces
    )
    return [
        ("IPv6 Explicit Configuration Present", "Yes" if context.ipv6_explicit else "No"),
        ("Dynamic WAN Addressing Present", "Yes" if dynamic_wan else "No"),
        ("SD-WAN Configuration Present", "Yes" if config.sdwans else "No"),
        ("SD-WAN Members", sum(len(item.members) for item in config.sdwans)),
        ("SD-WAN Explicit Status by VDOM", "\n".join(f"{item.vdom}: {item.status if 'status' in item.explicit_fields and item.status is not None else 'Not explicitly configured'}" for item in config.sdwans) or "Not configured"),
        ("NAT Review Items", nat_review_items),
        ("Broken References", len(context.derived.broken_references)),
        ("Topology Issues", topology_issues),
    ]


def _vdoms(context: _ExcelContext) -> list[str]:
    values = set(context.vdoms)
    values.update(
        getattr(item, "vdom", "root")
        for collection_name in (
            "interfaces",
            "zones",
            "addresses",
            "policies",
            "static_routes",
            "ipsec_phase1",
        )
        for item in getattr(context.config, collection_name, ())
    )
    return sorted(value for value in values if value is not None)
