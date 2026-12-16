"""Transport-independent TSF health and diagnostic log export services."""

from __future__ import annotations

from typing import Any

from fwmigrate.application.contracts import ArtifactResult
from fwmigrate.application.errors import ValidationError
from fwmigrate.application.tsf.logs import filter_log_rows


def _exporter_spec(fmt: str) -> tuple[Any, str, str]:
    from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report

    exporters = {
        "excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "pdf": (pdf_report, "pdf", "application/pdf"),
    }
    normalized_fmt = str(fmt or "excel").strip().lower()
    if normalized_fmt not in exporters:
        raise ValidationError("Unsupported export format.")
    return exporters[normalized_fmt]


def export_tsf_health_report(idx: Any, *, fmt: str = "excel", customer: str = "") -> ArtifactResult:
    from fwmigrate.tsf.health import analyze as analyze_health

    fn, ext, mime = _exporter_spec(fmt)
    rows, scanned, skipped = analyze_health(idx)
    data = fn(rows, scanned, skipped, str(customer or "")[:200])
    return ArtifactResult(filename=f"health_report.{ext}", mimetype=mime, content=data)


def export_tsf_diagnostic_report(
    rows: list[dict[str, Any]],
    *,
    categories: set[str] | None = None,
    levels: set[str] | None = None,
    query: str = "",
    fmt: str = "excel",
    customer: str = "",
) -> ArtifactResult:
    from fwmigrate.tsf.diagnostic_findings import findings

    fn, ext, mime = _exporter_spec(fmt)
    filtered = filter_log_rows(rows, categories=categories, levels=levels, query=query)
    report_rows = [
        {
            "Metric": o["Observation"],
            "Value": o["Timestamp"],
            "Status": "Observation",
            "Source": o["File"],
            "Line": o["Line"],
            "Command": o["Category"],
            "Evidence": o["Evidence"],
        }
        for o in findings(filtered)[:1000]
    ]
    cleaned_customer = str(customer or "")[:200]
    subtitle = f"{cleaned_customer} | Diagnostic observations (maximum 1000; partial input possible)".strip(" |")
    data = fn(
        report_rows,
        len({r["File"] for r in rows}),
        0,
        subtitle,
        title="Firewall Diagnostic Log Report",
    )
    return ArtifactResult(filename=f"diagnostic_report.{ext}", mimetype=mime, content=data)
