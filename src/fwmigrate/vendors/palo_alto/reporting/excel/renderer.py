"""Excel report renderer entry point (isolated from Web rendering)."""

from __future__ import annotations

from typing import Any

from fwmigrate.source_reporting.options import ExcelExportProfile


def export_panos_excel(
    analysis: Any,
    output: Any,
    *,
    profile: ExcelExportProfile | str = ExcelExportProfile.FULL,
    source_name: str | None = None,
    collection_status: Any = None,
    collection_parts: tuple[Any, ...] = (),
    collection_warnings: tuple[Any, ...] = (),
) -> Any:
    """Export a PAN-OS analysis to Excel preserving worksheets, styles, and streaming."""
    from ...export.excel import export_panos_excel as _render_excel

    return _render_excel(
        analysis,
        output,
        profile=profile,
        source_name=source_name,
        collection_status=collection_status,
        collection_parts=collection_parts,
        collection_warnings=collection_warnings,
    )


__all__ = ["export_panos_excel"]
