"""Unified Palo Alto PAN-OS reporting architecture."""

from __future__ import annotations

from .builder import build_report_dataset
from .context import PANReportContext
from .excel import EXCEL_SHEET_NAMES, export_panos_excel
from .models import PANReportDataset, PANReportSectionSpec
from .registry import REPORT_SECTIONS, REPORT_SECTIONS_BY_ID
from .web import WEB_SECTION_KEYS, build_panos_preview

__all__ = [
    "EXCEL_SHEET_NAMES",
    "PANReportContext",
    "PANReportDataset",
    "PANReportSectionSpec",
    "REPORT_SECTIONS",
    "REPORT_SECTIONS_BY_ID",
    "WEB_SECTION_KEYS",
    "build_panos_preview",
    "build_report_dataset",
    "export_panos_excel",
]
