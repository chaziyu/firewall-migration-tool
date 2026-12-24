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
    from fwmigrate.tsf.cli_snapshots import SnapshotCollector, snapshot_report_rows
    from fwmigrate.tsf.health import analyze as analyze_health

    fn, ext, mime = _exporter_spec(fmt)
    snapshots = SnapshotCollector()
    rows, scanned, skipped = analyze_health(idx, snapshots=snapshots)
    rows.extend(snapshot_report_rows(snapshots.result()))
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
    content: str = "findings",
) -> ArtifactResult:
    from fwmigrate.tsf.diagnostic_report import diagnostic_sections
    from fwmigrate.tsf.tac_report import text_report

    filtered = filter_log_rows(rows, categories=categories, levels=levels, query=query)
    sections = diagnostic_sections(filtered, content, customer)
    if fmt == "text":
        ext, mime, data = "txt", "text/plain", text_report(sections, "Firewall Diagnostic Log Report")
    else:
        fn, ext, mime = _exporter_spec(fmt)
        data = fn([], 0, 0, str(customer or "")[:200], title="Firewall Diagnostic Log Report", sections=sections)
    return ArtifactResult(filename=f"diagnostic_report.{ext}", mimetype=mime, content=data)


def preflight_tsf_tac_evidence(idx, selected):
    from fwmigrate.tsf.tac_report import preflight_tac_evidence

    return preflight_tac_evidence(idx, selected)


def export_tsf_tac_report(idx, payload, archive_info):
    from fwmigrate.tsf.tac_report import build_tac_sections, text_report

    fmt = str(payload.get("format") or "text").lower()
    content_kind = payload.get("content", "bundle")
    if content_kind not in ("bundle", "selected_evidence", "investigation_timeline"):
        raise ValidationError("Unsupported report content.")
    if fmt == "text":
        ext, mime, exporter = "txt", "text/plain", None
    else:
        exporter, ext, mime = _exporter_spec(fmt)
    sections = build_tac_sections(idx, payload, archive_info)
    if content_kind != "bundle":
        title = "Selected evidence" if content_kind == "selected_evidence" else "Incident timeline"
        sections = [section for section in sections if section["title"] in
                    ("Device and archive", "Investigation period", title, "Missing evidence and limits")]
    content = (text_report(sections) if exporter is None else
               exporter([], 0, 0, "", title="Firewall TAC Investigation Report", sections=sections))
    return ArtifactResult(filename=f"tac_investigation.{ext}", mimetype=mime, content=content)
