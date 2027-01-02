from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Mapping

from fwmigrate.source_reporting.excel_lifecycle import new_report_workbook, report_workbook, save_report_workbook

from openpyxl import Workbook
from openpyxl.cell import WriteOnlyCell
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

from fwmigrate.analysis.maintenance.lifecycle import evaluate_paloalto_lifecycle
from fwmigrate.source_reporting.options import ExcelExportProfile
from fwmigrate.source_reporting.cell_values import prepare_report_columns
from fwmigrate.source_reporting.collection_excel import collection_summary, write_collection_evidence
from fwmigrate.source_reporting.excel_style import extraction_report_value, check_report_dimensions, REPORT_BODY_NOTE, excel_safe_value, report_cell_value, append_readable_report_row, prepare_report_values, report_column_width, style_report_header, write_report_summary
from fwmigrate.source_reporting.excel_topology import TopologyStyle, configure_topology_sheet, ordered_topology_records, style_topology_row
from fwmigrate.source_reporting.fast_xlsx import FastCell, FastWorksheet
from fwmigrate.source_reporting.engineer_excel import ENGINEER_HEADERS, configure_engineer_sheet, finish_source_links, remember_source_link, style_severity
from fwmigrate.source_reporting.lifecycle import build_paloalto_lifecycle_excel_rows

from .excel_rows import ROW_BUILDERS, _PANExcelContext
from .excel_schema import SHEET_ORDER, HIDDEN_COLUMNS_BY_DEFAULT, SHEET_HEADERS, OWNER_COLUMNS, REQUIRED_COLUMNS_BY_SHEET
from ..source_report import PaloAltoSourceResult

_TITLE_FILL = PatternFill("solid", fgColor="17324D")
_TITLE_FONT = Font(color="FFFFFF", bold=True, size=14)
_MUTED_FONT = Font(color="64748B", italic=True)
_LINK_FONT = Font(color="0563C1", underline="single")
_TITLE_ALIGNMENT = Alignment(vertical="center")


def _write_summary(
    workbook: Workbook, context: _PANExcelContext, row_counts: Mapping[str, int], profile: ExcelExportProfile,
) -> None:
    sheet = workbook["Summary"] if "Summary" in workbook.sheetnames else workbook.create_sheet("Summary")
    coverage_sheets = {"Config Findings", "Review Summary", "Unresolved References", "Unsupported Source",
                       "Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"}
    lifecycle_result = evaluate_paloalto_lifecycle(
        context.config.detail_version or context.config.source_version,
        is_exact_version=bool(context.config.detail_version),
        allow_online=False,
    )
    serial_numbers = list(dict.fromkeys(
        serial.strip()
        for serial in (
            *(item.scope.device_serial if item.scope else None for item in context.config.system.system_settings),
            *(scope.device_serial for scope in context.config.scopes),
        )
        if isinstance(serial, str) and serial.strip()
    ))
    write_report_summary(
        sheet, title="PAN-OS Configuration Report", engineer_layout=True,
        metadata=(("Hostname", context.config.hostname),
                  ("Serial Number", ", ".join(serial_numbers) or None),
                  ("PAN-OS Version", context.config.detail_version or context.config.source_version),
                  ("Scopes", "\n".join(scope.name for scope in context.config.scopes) or None),
                  ("Source File", context.source_name)),
        profile=profile.value.upper(),
        validation=(("Errors", len(context.validation.errors)),
                    ("Warnings", len(context.validation.warnings)),
                    ("Unresolved References", sum(
                        item.status == "UNRESOLVED"
                        for item in context.analysis.relationships.reference_resolutions
                    ))),
        inventory=((name, count, name) for name, count in row_counts.items()
                   if name not in coverage_sheets),
        coverage=(*collection_summary(context.collection_status),
                  *((name, count, name) for name, count in row_counts.items() if name in coverage_sheets),
                  ("Source Inventory Records", len(context.config.source_inventory)),
                  ("Extraction Issues", len(context.config.extraction_issues)),
                  *((f"{status.replace('_', ' ').title()} Records", sum(
                      value == status for values in context.domain_statuses.values() for value in values))
                    for status in ("PARTIAL", "SOURCE_ONLY", "UNSUPPORTED")),
                  ("Export Limitations", (
                      "FAST omits Source Inventory, Extraction Coverage, and PAN-OS Source Appendix. "
                      "Use FULL for complete source traceability." if profile is ExcelExportProfile.FAST else
                      "FULL includes Source Inventory, Extraction Coverage, and PAN-OS Source Appendix."
                  ))),
        lifecycle=build_paloalto_lifecycle_excel_rows(lifecycle_result),
    )


def _write_table(
    workbook: Workbook, name: str, rows: Iterable[Mapping[str, Any]], *, full: bool = False,
    headers: tuple[str, ...] | None = None,
) -> int:
    headers = SHEET_HEADERS[name] if headers is None else headers
    sheet = workbook.create_sheet(name)
    configure_engineer_sheet(sheet)
    if name == "Interfaces":
        configure_topology_sheet(sheet)
    streaming = isinstance(sheet, FastWorksheet)
    sheet.sheet_view.showGridLines = True
    sheet.sheet_view.zoomScale = 90
    sheet.sheet_format.defaultRowHeight = 18
    sheet.row_dimensions[3].height = 30
    detail_columns = sum(header not in OWNER_COLUMNS for header in headers)
    sheet.freeze_panes = (
        "B4" if name == "Interfaces"
        else "D4" if name in {"Security Policies", "NAT Rules"}
        else "A4" if name == "Addresses"
        else "C4" if detail_columns > 12
        else "A4"
    )
    for column, header in enumerate(headers, 1):
        dimension = sheet.column_dimensions[get_column_letter(column)]
        dimension.width = report_column_width(header)
        dimension.hidden = header in HIDDEN_COLUMNS_BY_DEFAULT.get(name, ())
    if full:
        if len(headers) > 1:
            sheet.merged_cells.add(f"A1:{get_column_letter(len(headers))}1")
        if len(headers) > 2:
            sheet.merged_cells.add(f"B2:{get_column_letter(len(headers))}2")
        sheet.row_dimensions[1].height = 24
    title = WriteOnlyCell(sheet, name)
    title.fill, title.font = _TITLE_FILL, _TITLE_FONT
    title.alignment = _TITLE_ALIGNMENT
    sheet.append([title])
    link = WriteOnlyCell(sheet, "Back to Summary")
    link.hyperlink, link.font = "#'Summary'!A1", _LINK_FONT
    if name in ENGINEER_HEADERS:
        note = WriteOnlyCell(sheet, (
            ("FULL report. Row counts are listed in Summary. " if full else "")
            + "Derived configuration analysis only. No live health, reachability, or safe-deletion conclusion. "
            "Review native worksheets for evidence."
        ))
        note.font = _MUTED_FONT
        sheet.append([link, note])
    elif full:
        note = WriteOnlyCell(sheet, (
            "FULL report. Row counts are listed in Summary. "
            "Analysis Status reports validation only; NO_VALIDATION_ISSUES does not imply complete extraction. "
            "Source Inventory reports extraction coverage. " + REPORT_BODY_NOTE
        ))
        note.font = _MUTED_FONT
        sheet.append([link, note])
    else:
        sheet.append([link])
    cells = []
    for header in headers:
        cell = FastCell(header) if streaming else WriteOnlyCell(sheet, header)
        style_report_header(cell)
        cells.append(cell)
    sheet.append(cells)
    # Short metadata repeats across rows. Longer values still need cell-level overflow handling.
    safe_short_text = lru_cache(maxsize=256)(excel_safe_value)
    readable = name not in {"Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"}
    row_count = 0
    ordered = (ordered_topology_records(rows, lambda row: row.get("Topology ID"),
                                        lambda row: row.get("Topology Parent ID"))
               if name == "Interfaces" else ((row, 0) for row in rows))
    for row_count, (row, depth) in enumerate(ordered, 1):
        if name == "Config Findings":
            row = {**row, "Source Evidence": "Source Inventory" if full else "Not included in FAST"}
        row_number = row_count + 3
        check_report_dimensions(row_number, len(headers))
        if readable:
            values, native = prepare_report_values(sheet, row_number, (row.get(header) for header in headers), readable=True)
        else:
            values = []
            for column, header in enumerate(headers, 1):
                value = extraction_report_value(name, header, row.get(header))
                if isinstance(value, str):
                    value = safe_short_text(value) if len(value) <= 512 else report_cell_value(sheet, row_number, column, value)
                values.append(value)
            native = False
        if name == "Review Summary" and row.get("First Detail"):
            target = f"#'Config Findings'!{row['First Detail'].split('!', 1)[1]}"
            align = Alignment(vertical="top", wrap_text=True)
            if streaming:
                cell = FastCell("Open detail", font=_LINK_FONT, alignment=align, hyperlink=target)
            else:
                cell = WriteOnlyCell(sheet, "Open detail")
                cell.alignment = align
                cell.hyperlink = target
            values[headers.index("First Detail")] = cell
        style_severity(sheet, values, headers)
        remember_source_link(sheet, row_number, headers, row)
        if name == "Interfaces":
            values = style_topology_row(sheet, row_number, headers, values, TopologyStyle(
                depth, row.get("Kind"), bool(row.get("Topology Issues")),
            ))
        if readable:
            append_readable_report_row(sheet, row_number, values, sanitize=native)
        else:
            sheet.append(values)
    if row_count:
        sheet.auto_filter.ref = f"A3:{get_column_letter(len(headers))}{row_count + 3}"
    return row_count


def _build_workbook(context: _PANExcelContext, profile: ExcelExportProfile, workbook: Workbook | None = None) -> Workbook:
    workbook = workbook if workbook is not None else new_report_workbook(write_only=True)
    workbook.create_sheet("Summary")
    counts = {}
    full = profile is ExcelExportProfile.FULL
    full_only = {"Source Inventory", "Extraction Coverage", "PAN-OS Source Appendix"}
    required_sheets = {"Config Findings", "Review Summary"} | full_only
    fixed_schema = required_sheets | {"Unsupported Source", "Unresolved References", *ENGINEER_HEADERS}
    for name in SHEET_ORDER:
        if name == "Summary" or (not full and name in full_only):
            continue
        schema = SHEET_HEADERS[name]
        required = (*REQUIRED_COLUMNS_BY_SHEET.get(name, ()), "Name", "Scope Identity", "Source Record")
        prepared = prepare_report_columns(schema, ROW_BUILDERS[name](context), required,
                                          fixed=name in fixed_schema, keep_empty=name in required_sheets)
        if prepared is None:
            continue
        indices, records = prepared
        counts[name] = _write_table(workbook, name, records, full=full, headers=tuple(schema[i] for i in indices))
        del records, prepared
    finish_source_links(workbook)
    _write_summary(workbook, context, counts, profile)
    if full:
        from fwmigrate.extraction.diagnostics import domain_coverage_rows
        from fwmigrate.source_reporting.diagnostic_excel import write_diagnostic_coverage, write_diagnostic_inventory
        from ..web_report.shared import _jsonable
        from ..web_report.builder import build_panos_preview

        accounting = context.analysis.accounting
        write_diagnostic_coverage(workbook, domain_coverage_rows(
            (_jsonable(item) for item in accounting.coverage), accounting.domain_statuses))
        write_diagnostic_inventory(workbook, build_panos_preview(context.analysis, detail_section="source_inventory")["rows"])
    return workbook


def export_panos_excel(
    analysis: PaloAltoSourceResult, output: BinaryIO | str | Path, *,
    source_name: str | None = None, profile: ExcelExportProfile | str = ExcelExportProfile.FULL,
    collection_status: str | None = None, collection_parts: Iterable[Mapping[str, Any]] = (),
    collection_warnings: Iterable[str] = (),
) -> None:
    profile = ExcelExportProfile(profile)
    context = _PANExcelContext(analysis, source_name, collection_status=collection_status)
    with report_workbook(new_report_workbook(write_only=True)) as workbook:
        _build_workbook(context, profile, workbook=workbook)
        write_collection_evidence(workbook, collection_status, collection_parts, collection_warnings)
        if isinstance(output, (str, Path)):
            Path(output).parent.mkdir(parents=True, exist_ok=True)
        save_report_workbook(workbook, output)
