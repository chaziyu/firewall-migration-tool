"""Excel worksheet schema derived from the unified report section registry."""

from __future__ import annotations

from ..registry import REPORT_SECTIONS

EXCEL_SHEET_NAMES: dict[str, str] = {
    spec.section_id: spec.excel_sheet for spec in REPORT_SECTIONS if spec.excel_sheet
}

__all__ = ["EXCEL_SHEET_NAMES"]
