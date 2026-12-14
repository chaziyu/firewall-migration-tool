"""Transport-independent source Excel export service."""

from __future__ import annotations

import io
import re
from time import perf_counter
from typing import Any, BinaryIO

from fwmigrate.application.contracts import AnalysisResult, ArtifactResult
from fwmigrate.application.dependencies import ApplicationDependencies
from fwmigrate.source_reporting import ExcelExportMetrics, ExcelExportProfile, XLSX_MIMETYPE


def safe_vendor_filename(vendor_id: str) -> str:
    """Return a deterministic, filesystem-safe vendor identifier."""
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", vendor_id).strip("._") or "source"


class SourceExportService:
    """Builds vendor-native Excel inventory workbooks."""

    def __init__(self, deps: ApplicationDependencies) -> None:
        self.deps = deps

    def export_excel(
        self,
        entry: AnalysisResult,
        *,
        profile: ExcelExportProfile = ExcelExportProfile.FAST,
        metrics: Any = None,
        output: BinaryIO | None = None,
    ) -> ArtifactResult:
        vendor = entry.source_vendor
        reporter = self.deps.source_reporters.get(vendor)
        workbook = output if output is not None else io.BytesIO()
        export_started = perf_counter()
        export_metrics = (
            ExcelExportMetrics()
            if metrics is not None and profile is ExcelExportProfile.FAST and vendor == "fortigate"
            else None
        )
        export_options: dict[str, Any] = {"profile": profile, "source_name": entry.source_name}
        if entry.collection_status is not None:
            export_options["collection_status"] = entry.collection_status.value
            if isinstance(entry.evidence, dict):
                export_options["collection_parts"] = entry.evidence.get("parts", ())
                export_options["collection_warnings"] = entry.evidence.get("warnings", ())
        if export_metrics is not None:
            export_options["metrics"] = export_metrics
        try:
            reporter.export_excel(entry.analysis, workbook, **export_options)
            if output is None:
                content = workbook.getvalue()
            else:
                workbook.seek(0)
                content = workbook
        except BaseException:
            if output is not None:
                output.close()
            raise
        finally:
            if output is None:
                workbook.close()

        if metrics is not None:
            metrics.add("excel export call", (perf_counter() - export_started) * 1000)
            if export_metrics is not None:
                metrics.details["excel_export"] = export_metrics.as_dict()

        return ArtifactResult(
            filename=f"firewall_inventory_{safe_vendor_filename(vendor)}.xlsx",
            mimetype=XLSX_MIMETYPE,
            content=content,
        )
