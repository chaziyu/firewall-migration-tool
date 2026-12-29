"""Lightweight presentation shared by vendor-native Excel reports."""

from openpyxl.cell import WriteOnlyCell
from datetime import datetime, timezone

from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet
from .fast_xlsx import FastCell, FastWorksheet, _fast_xlsx_native
from .options import ExcelReportLimitError
from .excel_topology import configure_topology_sheet, style_topology_row
from .cell_values import excel_safe_value as excel_safe_value

MAX_REPORT_ROWS = 1_048_576
MAX_REPORT_COLUMNS = 16_384


def check_report_dimensions(row, columns):
    if row > MAX_REPORT_ROWS or columns > MAX_REPORT_COLUMNS:
        raise ExcelReportLimitError("Report exceeds Excel worksheet row or column limits")

_HEADER_FILL = PatternFill("solid", fgColor="0F766E")
_HEADER_FONT = Font(color="FFFFFF", bold=True, size=10)
_TITLE_FILL = PatternFill("solid", fgColor="17324D")
_TITLE_FONT = Font(color="FFFFFF", bold=True, size=14)
_TITLE_ALIGNMENT = Alignment(vertical="center")
_LINK_FONT = Font(color="0563C1", underline="single")
_HEADER_ALIGNMENT = Alignment(wrap_text=True, vertical="center")
_BODY_ALIGNMENT = Alignment(wrap_text=True, vertical="top")
REPORT_BODY_NOTE = "Long values use bounded-height rows; use the formula bar for full cell text."
_HEADER_BORDER = Border(bottom=Side(style="thin", color="D9E2DF"))



def style_report_header(cell) -> None:
    """Use the same compact header in native and streaming vendor worksheets."""
    cell.fill, cell.font, cell.alignment = _HEADER_FILL, _HEADER_FONT, _HEADER_ALIGNMENT
    cell.border = _HEADER_BORDER


def _readability_columns(sheet, num_cols: int):
    is_fast = isinstance(sheet, FastWorksheet)
    is_write_only = is_fast or sheet.parent.write_only
    columns = getattr(sheet, "_report_readability_columns", ()) if is_write_only else ()
    if len(columns) != num_cols:
        columns = tuple((max(1, int(dimension.width or 28) - 2), bool(dimension.hidden))
                        for dimension in (sheet.column_dimensions[get_column_letter(column)]
                                          for column in range(1, num_cols + 1)))
        if is_write_only:
            sheet._report_readability_columns = columns
    return columns, is_fast


def readable_report_row(sheet, row_number, values):
    """Wrap long visible business values; keep short and hidden evidence cells plain."""
    result = []
    lines = 1
    columns, is_fast = _readability_columns(sheet, len(values))
    wrap_style_id = sheet.parent.body_wrap_style_id if is_fast else None
    for value, (width, hidden) in zip(values, columns):
        if (type(value) is str or isinstance(value, str)) and not hidden and ("\n" in value or len(value) > width):
            if is_fast:
                result.append(FastCell(value, style_id=wrap_style_id))
            else:
                cell = WriteOnlyCell(sheet, value)
                cell.alignment = _BODY_ALIGNMENT
                result.append(cell)
            if lines < 27:
                lines = max(lines, _bounded_wrap_lines(value, width))
        else:
            result.append(value)
    if lines > 1:
        # Excel caps row heights; full values remain available in the cell/overflow sheet.
        sheet.row_dimensions[row_number].height = min(409, lines * 15 + 4)
    return result


def _bounded_wrap_lines(value, width):
    """Estimate only enough lines to reach Excel's row-height cap without slow textwrap regexes."""
    lines = 0
    max_single_line = width * 27
    for line in value.split("\n", 27):
        line_len = len(line)
        if line_len <= width:
            lines += 1
        elif line_len > max_single_line:
            return 27
        else:
            lines += (line_len + width - 1) // width
        if lines >= 27:
            return 27
    return lines


def prepare_report_values(sheet, row_number, values, *, readable=False):
    """Prepare values once; defer safe scalar sanitation to the native readable writer."""
    native = (
        readable and isinstance(sheet, FastWorksheet)
        and getattr(_fast_xlsx_native, "serialize_readable_row", None) is not None
    )
    prepared = [
        value if native and (not isinstance(value, str)
                             or len(value) < 5400
                             or (len(value) < 32700 and value.isprintable()))
        else report_cell_value(sheet, row_number, column, value)
        for column, value in enumerate(values, 1)
    ]
    return prepared, native


def append_readable_report_row(sheet, row_number, values, *, sanitize: bool = False):
    """Release dimensions after a streaming row has consumed its formatting."""
    serialize_fn = getattr(_fast_xlsx_native, "serialize_readable_row", None)
    if serialize_fn is not None and isinstance(sheet, FastWorksheet) and not sheet.closed and sheet._rows_file is not None:
        columns, _ = _readability_columns(sheet, len(values))
        row_num = sheet._row_num + 1
        sheet._row_num = row_num
        rdim = sheet.row_dimensions.pop(row_num, None)
        if rdim is None:
            outline_level = 0
            explicit_height = None
        else:
            outline_level = int(rdim.outlineLevel) if rdim.outlineLevel else 0
            explicit_height = rdim.height
        sheet.flush_batch()
        sheet._rows_file.write(
            serialize_fn(
                row_num,
                values,
                columns,
                sheet.parent.body_wrap_style_id,
                outline_level,
                explicit_height,
                sanitize,
                FastCell,
                sheet.parent._styles.register_cell,
                sheet._hyperlinks,
                excel_safe_value,
            )
        )
        return
    if sanitize:
        values = [excel_safe_value(v) for v in values]
    sheet.append(readable_report_row(sheet, row_number, values))
    if sheet.parent.write_only:
        sheet.row_dimensions.pop(row_number, None)


def report_column_width(header) -> int:
    """Bound widths using labels only, without scanning or styling source rows."""
    words = str(header).lower().replace("_", " ").split()
    if any(word in words for word in ("description", "comments", "notes", "settings", "reasons", "members", "addresses", "value")):
        return 44
    if words and (words[-1] in {"id", "count", "port", "vlan", "enabled"} or words == ["vdom"]):
        return 16
    return 28


def write_report_summary(
    sheet, *, title, metadata, profile, validation, inventory, coverage=(), indicators=(), lifecycle=(), engineer_layout=False,
) -> None:
    """Present vendor-owned metrics in two clean flat tables with header-only styling."""
    if engineer_layout:
        from .engineer_excel import configure_engineer_sheet, sheet_group, GROUP_ORDER
        configure_engineer_sheet(sheet)
    sheet._report_summary_written = True
    sheet._report_engineer_layout = engineer_layout
    sheet.sheet_view.showGridLines = True
    sheet.sheet_view.zoomScale = 90
    sheet.sheet_format.defaultRowHeight = 18
    sheet.freeze_panes = "A4"
    sheet.sheet_properties.pageSetUpPr.fitToPage = True
    sheet.page_setup.orientation = "portrait"
    sheet.page_setup.paperSize = Worksheet.PAPERSIZE_A4
    sheet.page_setup.fitToWidth, sheet.page_setup.fitToHeight = 1, 0
    sheet.print_options.horizontalCentered = True
    for column, width in zip("ABCD", (30, 36, 54, 16)):
        sheet.column_dimensions[column].width = width
    row_number = 0
    col_widths = (30, 36, 54, 16)

    def append_row(values, *, title_band=False, header=False, link_col=None, link_target=None):
        nonlocal row_number
        row_number += 1
        values = tuple(values)
        if title_band:
            sheet.row_dimensions[row_number].height = 30
        elif header:
            sheet.row_dimensions[row_number].height = 26
        else:
            lines = 1
            for idx, val in enumerate(values):
                if isinstance(val, str) and idx < len(col_widths):
                    w = max(1, col_widths[idx] - 2)
                    if "\n" in val or len(val) > w:
                        lines = max(lines, _bounded_wrap_lines(val, w))
            if lines > 1:
                sheet.row_dimensions[row_number].height = min(409, lines * 15 + 4)

        cells = []
        pad_len = 4 if (title_band or header) else len(values)
        for index in range(pad_len):
            raw = values[index] if index < len(values) else None
            value = "Not reported" if raw is None and index < len(values) else raw
            cell = WriteOnlyCell(sheet, report_cell_value(sheet, row_number, index + 1, value))
            cell.row, cell.column = row_number, index + 1
            if title_band:
                cell.fill, cell.font = _TITLE_FILL, _TITLE_FONT
                cell.alignment = Alignment(vertical="center", horizontal="left")
            elif header:
                style_report_header(cell)
            else:
                if isinstance(value, int) and not isinstance(value, bool):
                    cell.number_format = "#,##0"
                elif isinstance(value, str) and index < len(col_widths) and ("\n" in value or len(value) > col_widths[index] - 2):
                    cell.alignment = _BODY_ALIGNMENT
                if link_target and link_col == index:
                    target = link_target.replace("'", "''")
                    cell.hyperlink = f"#'{target}'!A1"
                    cell.font = Font(color="0563C1", underline="single")
            cells.append(cell)
        sheet.append(cells)

    def append_blank():
        nonlocal row_number
        row_number += 1
        sheet.append(())

    append_row([title], title_band=True)
    append_blank()

    # Table 1: Flat Overview (Source Details, Lifecycle, Validation, Coverage, Indicators)
    append_row(["Category", "Metric", "Value", "Sheet"], header=True)
    for label, value in (*metadata, ("Export Profile", profile),
                         ("Generated UTC", datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))):
        append_row(["Source Details", label, value])
    if not engineer_layout:
        for label, value in lifecycle:
            append_row(["Lifecycle & Firmware", label, value])
    for label, value in validation:
        target = "Unresolved References" if label == "Unresolved References" else "Review Summary" if label == "Finding groups" else "Config Findings"
        if target in sheet.parent.sheetnames:
            append_row(["Validation", label, value, "Open"], link_col=3, link_target=target)
        else:
            append_row(["Validation", label, value])
    if "Review Summary" in sheet.parent.sheetnames:
        detail = sheet.parent["Review Summary"]
        count = getattr(detail, "_report_row_count", None)
        append_row(["Validation", "Finding groups", max(0, count - 1) if count is not None else None, "Open"], link_col=3, link_target="Review Summary")
    if engineer_layout:
        for label, value in lifecycle:
            append_row(["Lifecycle & Firmware", label, value])
    for label, value, *target in coverage:
        link = target[0] if target and target[0] in sheet.parent.sheetnames else None
        if link:
            append_row(["Source Coverage", label, value, "Open"], link_col=3, link_target=link)
        else:
            append_row(["Source Coverage", label, value])
    for label, value in indicators:
        append_row(["Migration Indicators", label, value])

    append_blank()

    # Table 2: Configuration Inventory (exported sheets first, then Not exported)
    append_row(["CONFIGURATION INVENTORY", "Count", "Sheet", "Category"] if engineer_layout else ["CONFIGURATION INVENTORY", "Count", "Sheet"], header=True)
    sheetnames = set(sheet.parent.sheetnames)
    exported_rows = []
    unexported_rows = []
    for label, count, target in inventory:
        available = target in sheetnames if target else False
        entry = (label, count, target, available)
        (exported_rows if available else unexported_rows).append(entry)
    if engineer_layout:
        exported_rows.sort(key=lambda entry: GROUP_ORDER.index(sheet_group(entry[2])[0]))
    for label, count, target, available in (*exported_rows, *unexported_rows):
        values = [label, count, "Open" if available else "Not exported"]
        if engineer_layout:
            values.append(sheet_group(target)[0] if target else None)
        append_row(
            values,
            link_col=2 if available else None,
            link_target=target if available else None,
        )

    sheet.print_area = f"A1:D{row_number}"



def report_cell_value(sheet, row, column, value):
    """Preserve oversized sanitized text in ordered, worksheet-linked parts."""
    if value is None or type(value) is int or type(value) is float or type(value) is bool:
        return value
    value = excel_safe_value(value)
    if (type(value) is not str and not isinstance(value, str)) or len(value) <= 32767:
        return value
    workbook = sheet.parent
    overflow = getattr(workbook, "_report_text_overflow", None)
    if overflow is None:
        overflow = workbook.create_sheet("Text Overflow")
        workbook._report_text_overflow = overflow
        overflow.column_dimensions["E"].width = 60
        append_report_row(overflow, ("Source Sheet", "Source Cell", "Part", "Total Parts", "Text"))
        if not workbook.write_only:
            style_fast_sheet(overflow, header_row=getattr(overflow, "_report_header_row", 1))
    coordinate = f"{get_column_letter(column)}{row}"
    total = (len(value) + 32766) // 32767
    is_fast_overflow = isinstance(overflow, FastWorksheet)
    for part, start in enumerate(range(0, len(value), 32767), 1):
        chunk = value[start:start + 32767]
        if is_fast_overflow:
            cell = FastCell(chunk, data_type="s")
        else:
            cell = WriteOnlyCell(overflow, chunk)
            # Explicit string cells protect chunks that happen to start with '='.
            cell.data_type = "s"
        append_report_row(overflow, (sheet.title, coordinate, part, total, cell))
    first_row = getattr(overflow, "_report_header_row", 1)
    overflow.auto_filter.ref = f"A{first_row}:E{overflow._report_row_count + first_row - 1}"
    return f"See {overflow.title}: {sheet.title}!{coordinate} ({total} parts)"


def style_fast_sheet(sheet, *, header_row: int = 1) -> None:
    """Style headers only; leave body cells on Excel's native grid."""
    sheet.sheet_view.showGridLines = True
    sheet.sheet_view.zoomScale = 90
    sheet.sheet_format.defaultColWidth = 28
    sheet.sheet_format.defaultRowHeight = 18
    sheet.row_dimensions[header_row].height = 30
    for column in range(1, sheet.max_column + 1):
        letter = get_column_letter(column)
        cell = sheet.cell(header_row, column)
        dimension = sheet.column_dimensions[letter]
        if dimension.width == 13:
            dimension.width = report_column_width(cell.value)
        style_report_header(cell)
    sheet.freeze_panes = f"A{header_row + 1}"
    sheet.auto_filter.ref = f"A{header_row}:{get_column_letter(sheet.max_column)}{sheet.max_row}"


def extraction_report_value(sheet_name, header, value):
    """Translate only extraction evidence columns, never operational statuses."""
    from fwmigrate.extraction.models import extraction_status_label

    if sheet_name in {"Source Inventory", "Extraction Coverage"} and header in {
        "Status", "Extraction Status", "Extraction", "Model Coverage",
    }:
        return extraction_status_label(value)
    return value


def append_report_row(sheet, values, *, topology=None) -> None:
    """Append vendor-owned values to either a normal or streaming worksheet."""
    count = getattr(sheet, "_report_row_count", 0)
    values = tuple(values)
    if count == 0 and sheet.title == "Interfaces":
        configure_topology_sheet(sheet)
        sheet._report_topology_headers = values
    if sheet.title in {"Source Inventory", "Extraction Coverage"}:
        if count == 0:
            sheet._report_extraction_headers = values
        else:
            headers = sheet._report_extraction_headers
            values = tuple(extraction_report_value(sheet.title, header, value)
                           for header, value in zip(headers, values, strict=True))
    if not sheet.parent.write_only:
        if count == 0 and sheet.title != "Summary":
            sheet._report_header_row = 3
            sheet.append([sheet.title])
            title_cell = sheet.cell(1, 1)
            title_cell.fill, title_cell.font, title_cell.alignment = _TITLE_FILL, _TITLE_FONT, _TITLE_ALIGNMENT
            sheet.row_dimensions[1].height = 24
            sheet.append(["Back to Summary"])
            link_cell = sheet.cell(2, 1)
            link_cell.hyperlink, link_cell.font = "#'Summary'!A1", _LINK_FONT
        row = sheet._current_row + 1
        check_report_dimensions(row, len(values))
        values = tuple(report_cell_value(sheet, row, column, value) for column, value in enumerate(values, 1))
        if topology is not None:
            values = style_topology_row(sheet, row, sheet._report_topology_headers, values, topology)
        sheet.append(values)
        sheet._report_row_count = count + 1
        return
    header_row = getattr(sheet, "_report_header_row", 1 if sheet.title == "Summary" else 3)
    row = count + header_row
    check_report_dimensions(row, len(values))
    values, _ = prepare_report_values(sheet, row, values)
    if count == 0:
        sheet._report_column_count = len(values)
        if isinstance(sheet, FastWorksheet) and sheet.title in {"Config Findings", "Migration Review", "Review Summary"} and "Severity" in values:
            sheet._report_severity_headers = values
        sheet._report_header_row = header_row
        sheet.sheet_view.showGridLines = True
        sheet.sheet_view.zoomScale = 90
        sheet.sheet_format.defaultColWidth = 28
        sheet.sheet_format.defaultRowHeight = 18
        for column, value in enumerate(values, 1):
            dimension = sheet.column_dimensions[get_column_letter(column)]
            if dimension.width == 13:
                dimension.width = report_column_width(value)
        if header_row == 3:
            sheet.row_dimensions[1].height = 24
            sheet.row_dimensions[3].height = 30
            sheet.freeze_panes = "A4"
            title = WriteOnlyCell(sheet, sheet.title)
            title.fill, title.font, title.alignment = _TITLE_FILL, _TITLE_FONT, _TITLE_ALIGNMENT
            sheet.append([title])
            link = WriteOnlyCell(sheet, "Back to Summary")
            link.hyperlink, link.font = "#'Summary'!A1", _LINK_FONT
            sheet.append([link])
        else:
            sheet.row_dimensions[1].height = 30
            sheet.freeze_panes = "A2"
        cells = []
        for value in values:
            cell = WriteOnlyCell(sheet, value)
            style_report_header(cell)
            cells.append(cell)
        sheet.append(cells)
    else:
        if headers := getattr(sheet, "_report_severity_headers", None):
            from .engineer_excel import style_severity
            values = list(values)
            style_severity(sheet, values, headers)
        if topology is not None:
            values = style_topology_row(sheet, row, sheet._report_topology_headers, values, topology)
        sheet.append(values)
    sheet._report_row_count = count + 1


def write_compact_report_sheet(workbook, name, headers, rows, *, required=(), format_value=lambda value: value, hidden=(), fixed=False, keep_empty=False):
    """Select headers on raw projected values before writing a single worksheet."""
    from .cell_values import prepare_report_columns

    prepared = prepare_report_columns(headers, rows, required, fixed=fixed, keep_empty=keep_empty)
    if prepared is None:
        return None
    indices, records = prepared
    sheet = workbook.create_sheet(name)
    for column, index in enumerate(indices, 1):
        if headers[index] in hidden:
            sheet.column_dimensions[get_column_letter(column)].hidden = True
    append_report_row(sheet, tuple(headers[index] for index in indices))
    for record in records:
        append_report_row(sheet, tuple(format_value(record[index]) for index in indices),
                          topology=getattr(record, "topology", None))
    return sheet


def append_report_navigation(workbook, *, column: int = 5) -> None:
    """Append sheet links below a streaming summary."""
    summary = workbook["Summary"]
    summary.column_dimensions[get_column_letter(column)].width = 34
    header = WriteOnlyCell(summary, "Workbook navigation")
    header.fill, header.font = _HEADER_FILL, _HEADER_FONT
    summary.append([None] * (column - 1) + [header])
    for sheet in workbook.worksheets:
        if sheet is summary:
            continue
        cell = WriteOnlyCell(summary, sheet.title)
        cell.hyperlink = f"#'{sheet.title}'!A1"
        cell.font = Font(color="0563C1", underline="single")
        summary.append([None] * (column - 1) + [cell])


def finish_report_workbook(workbook, *, summary_title: str | None = None) -> None:
    """Finalize details; summary_title applies only to legacy summaries.

    Modern summaries get their title from write_report_summary, including streaming exports.
    """
    if getattr(workbook["Summary"], "_report_summary_written", False):
        if getattr(workbook["Summary"], "_report_engineer_layout", False):
            from .engineer_excel import configure_engineer_sheet, order_engineer_sheets
            for sheet in workbook.worksheets:
                configure_engineer_sheet(sheet)
            # All six native exporters use the streaming workbook. Preserve
            # the same sheet objects and their links while ordering the tabs.
            if isinstance(workbook.worksheets, list) and isinstance(workbook["Summary"], FastWorksheet):
                workbook.worksheets[:] = [workbook[name] for name in order_engineer_sheets(workbook.sheetnames)]
        for sheet in workbook.worksheets:
            if sheet.title == "Summary":
                continue
            if workbook.write_only:
                first_row = getattr(sheet, "_report_header_row", 1)
                sheet.auto_filter.ref = (
                    f"A{first_row}:{get_column_letter(sheet._report_column_count)}"
                    f"{sheet._report_row_count + first_row - 1}"
                )
            else:
                header_row = getattr(sheet, "_report_header_row", 1)
                style_fast_sheet(sheet, header_row=header_row)
                if header_row == 1:
                    sheet.cell(1, 1).hyperlink = "#'Summary'!A1"
        return
    if workbook.write_only:
        append_report_navigation(workbook)
        for sheet in workbook.worksheets:
            if sheet.title == "Summary":
                continue
            first_row = getattr(sheet, "_report_header_row", 1)
            sheet.auto_filter.ref = (
                f"A{first_row}:{get_column_letter(sheet._report_column_count)}{sheet._report_row_count + first_row - 1}"
            )
        return
    if summary_title:
        summary = workbook["Summary"]
        summary.insert_rows(1)
        summary.merge_cells(start_row=1, start_column=1, end_row=1, end_column=6)
        summary.cell(1, 1, summary_title)
        summary.cell(1, 1).fill = _TITLE_FILL
        summary.cell(1, 1).font = _TITLE_FONT
        summary.row_dimensions[1].height = 30
        summary.freeze_panes = "A3"
        summary.sheet_view.showGridLines = True
        for column in range(1, 7):
            summary.column_dimensions[get_column_letter(column)].width = 28
    summary = workbook["Summary"]
    for sheet in workbook.worksheets:
        style_fast_sheet(sheet, header_row=2 if sheet is summary and summary_title else getattr(sheet, "_report_header_row", 1))
    if summary_title:
        for column in range(1, summary.max_column + 1):
            cell = summary.cell(2, column)
            cell.fill, cell.font = _HEADER_FILL, _HEADER_FONT
        summary.freeze_panes = "A3"
        summary.column_dimensions["A"].width = 34
        summary.column_dimensions["B"].width = 34
        summary.column_dimensions["E"].width = 34
        nav_header = summary.cell(3, 5, "Workbook navigation")
        nav_header.fill, nav_header.font = _HEADER_FILL, _HEADER_FONT
        nav_row = 4
    else:
        summary.append(())
        summary.append(("Workbook navigation",))
        nav_row = summary.max_row
    for sheet in workbook.worksheets:
        if sheet is summary:
            continue
        cell = summary.cell(nav_row, 5 if summary_title else 1, sheet.title)
        cell.hyperlink = f"#'{sheet.title}'!A1"
        cell.font = Font(color="0563C1", underline="single")
        sheet.cell(1, 1).hyperlink = "#'Summary'!A1"
        nav_row += 1
