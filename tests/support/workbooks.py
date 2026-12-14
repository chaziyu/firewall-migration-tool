"""Cached Excel workbook export and row-reading helpers for tests."""

from __future__ import annotations

from functools import lru_cache
import io

from openpyxl import load_workbook

from tests.support.analysis import analyze_source_cached, get_reporter


@lru_cache(maxsize=None)
def export_workbook_bytes(
    vendor: str,
    source_text: str,
    *,
    profile: str = "full",
    source_name: str | None = None,
) -> bytes:
    """Export and cache workbook bytes once per immutable ``(vendor, source_text, profile, source_name)``."""
    reporter = get_reporter(vendor)
    analysis = analyze_source_cached(vendor, source_text)
    output = io.BytesIO()
    kwargs = {"profile": profile}
    if source_name is not None:
        kwargs["source_name"] = source_name
    reporter.export_excel(analysis, output, **kwargs)
    return output.getvalue()


def open_workbook_from_bytes(payload: bytes, *, read_only: bool = True, data_only: bool = True):
    """Load an openpyxl workbook from in-memory bytes."""
    return load_workbook(io.BytesIO(payload), read_only=read_only, data_only=data_only)


def export_and_open_workbook(
    vendor: str,
    source_text: str,
    *,
    profile: str = "full",
    source_name: str | None = None,
    read_only: bool = True,
    data_only: bool = True,
):
    """Export (cached) and open a workbook for ``(vendor, source_text, profile)``."""
    payload = export_workbook_bytes(vendor, source_text, profile=profile, source_name=source_name)
    return open_workbook_from_bytes(payload, read_only=read_only, data_only=data_only)


def read_sheet_rows(workbook, sheet_name: str, *, header_row: int = 3) -> list[dict[object, object]]:
    """Return dict rows for ``sheet_name`` keyed by ``header_row`` values."""
    sheet = workbook[sheet_name]
    headers = next(sheet.iter_rows(min_row=header_row, max_row=header_row, values_only=True))
    return [dict(zip(headers, row)) for row in sheet.iter_rows(min_row=header_row + 1, values_only=True)]


def export_sheet_rows(
    vendor: str,
    source_text: str,
    sheet_name: str,
    *,
    header_row: int = 3,
    profile: str = "full",
    data_only: bool = True,
) -> list[dict[object, object]]:
    """Export (cached) and return dict rows for ``sheet_name``."""
    workbook = export_and_open_workbook(
        vendor,
        source_text,
        profile=profile,
        read_only=True,
        data_only=data_only,
    )
    try:
        return read_sheet_rows(workbook, sheet_name, header_row=header_row)
    finally:
        workbook.close()
