"""Excel presentation renderer for Preventive Maintenance (PM) Lookup results."""

from __future__ import annotations

from functools import lru_cache
from io import BytesIO
from typing import Any


@lru_cache(maxsize=1)
def _excel_styles() -> dict[str, Any]:
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

    return {
        "status_fills": {
            "pass": PatternFill("solid", fgColor="E8F8F0"),
            "warn": PatternFill("solid", fgColor="FFF3CD"),
            "fail": PatternFill("solid", fgColor="FDECEA"),
            "info": PatternFill("solid", fgColor="EAF4FB"),
        },
        "status_fonts": {
            "pass": Font(bold=True, color="166534"),
            "warn": Font(bold=True, color="854D0E"),
            "fail": Font(bold=True, color="991B1B"),
            "info": Font(bold=True, color="075985"),
        },
        "title_fill": PatternFill("solid", fgColor="17324D"),
        "title_font": Font(color="FFFFFF", bold=True, size=14),
        "meta_label_font": Font(bold=True, color="334155"),
        "cell_border": Border(bottom=Side(style="hair", color="E2E8F0")),
        "align_center": Alignment(vertical="center"),
        "align_center_wrap": Alignment(vertical="center", wrap_text=True),
        "align_top_wrap": Alignment(vertical="top", wrap_text=True),
    }


def export_pm_checklist_excel(result: dict[str, Any]) -> bytes:
    """Render a PM Lookup evaluation result to a formatted single-sheet Excel workbook."""
    from openpyxl import Workbook

    from .excel_style import excel_safe_value, style_report_header

    styles = _excel_styles()
    wb = Workbook()
    ws = wb.active
    ws.title = "PM Lookup"
    ws.sheet_view.showGridLines = True
    ws.sheet_view.zoomScale = 90

    widths = (10, 22, 30, 12, 54, 54)
    for idx, width in enumerate(widths, start=1):
        col_letter = chr(ord("A") + idx - 1)
        ws.column_dimensions[col_letter].width = width

    ws.merge_cells("A1:F1")
    title_cell = ws.cell(1, 1, excel_safe_value(f"{result['vendor_label']} Preventive Maintenance (PM) Lookup"))
    title_cell.fill = styles["title_fill"]
    title_cell.font = styles["title_font"]
    title_cell.alignment = styles["align_center"]
    ws.row_dimensions[1].height = 28

    summary = result["summary"]
    meta_rows = [
        ("Hostname", result["hostname"], "Summary", result["subtitle"]),
        (
            "Checks",
            f"{summary['total']} total",
            "Status Breakdown",
            f"Pass: {summary['pass']} · Warn: {summary['warn']} · Fail: {summary['fail']} · Info: {summary['info']}",
        ),
    ]
    for r_idx, (k1, v1, k2, v2) in enumerate(meta_rows, start=2):
        c1 = ws.cell(r_idx, 1, excel_safe_value(k1))
        c2 = ws.cell(r_idx, 2, excel_safe_value(v1))
        c3 = ws.cell(r_idx, 3, excel_safe_value(k2))
        ws.merge_cells(start_row=r_idx, start_column=4, end_row=r_idx, end_column=6)
        c4 = ws.cell(r_idx, 4, excel_safe_value(v2))
        c1.font = styles["meta_label_font"]
        c3.font = styles["meta_label_font"]
        for cell in (c1, c2, c3, c4):
            cell.alignment = styles["align_center_wrap"]
            cell.border = styles["cell_border"]
        ws.row_dimensions[r_idx].height = 20

    header_row = 5
    headers = ("No.", "Category", "Task", "Status", "Config Finding", "Recommendation / Follow-up")
    ws.row_dimensions[header_row].height = 26
    for col_idx, header in enumerate(headers, start=1):
        cell = ws.cell(header_row, col_idx, header)
        style_report_header(cell)

    for offset, row in enumerate(result["rows"], start=1):
        r_idx = header_row + offset
        values = (
            row["no"],
            row["category"],
            row["task"],
            row["status"],
            row["finding"],
            row["guidance"],
        )
        status_key = row["status"].strip().lower()
        status_fill = styles["status_fills"].get(status_key)
        status_font = styles["status_fonts"].get(status_key)
        for col_idx, val in enumerate(values, start=1):
            cell = ws.cell(r_idx, col_idx, excel_safe_value(val))
            cell.alignment = styles["align_top_wrap"]
            cell.border = styles["cell_border"]
            if col_idx == 4 and status_fill is not None and status_font is not None:
                cell.fill = status_fill
                cell.font = status_font
        ws.row_dimensions[r_idx].height = 34

    ws.freeze_panes = f"A{header_row + 1}"
    ws.auto_filter.ref = f"A{header_row}:F{header_row + len(result['rows'])}"

    buf = BytesIO()
    wb.save(buf)
    return buf.getvalue()
