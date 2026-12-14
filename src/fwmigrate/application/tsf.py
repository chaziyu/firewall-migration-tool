"""Transport-independent TSF health, event search, and log analysis services."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
import re
from typing import Any

from fwmigrate.analysis.maintenance.lifecycle import evaluate_paloalto_lifecycle
from fwmigrate.application.contracts import ArtifactResult
from fwmigrate.application.errors import ValidationError
from fwmigrate.source_reporting.lifecycle import build_paloalto_lifecycle_card

_EVENT_TS_RE = re.compile(r"\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}")
_EVENT_LVL_RE = re.compile(r"\b(critical|high|error|warn(?:ing)?|failed|timeout|down)\b", re.IGNORECASE)


def filter_log_rows(
    rows: list[dict[str, Any]],
    *,
    categories: set[str] | None,
    levels: set[str] | None,
    query: str,
) -> list[dict[str, Any]]:
    q_fold = query.casefold().strip()
    return [
        r
        for r in rows
        if (categories is None or r["Category"] in categories)
        and (levels is None or r["Level"] in levels)
        and (not q_fold or q_fold in r["Text"].casefold())
    ]


def build_log_analysis_payload(
    scan_id: str,
    rows: list[dict[str, Any]],
    limited: bool,
    session_id: str = "",
) -> dict[str, Any]:
    from fwmigrate.tsf.connection_view import conversations
    from fwmigrate.tsf.diagnostic_findings import findings
    from fwmigrate.tsf.log_groups import summarize, trace_groups
    from fwmigrate.tsf.log_review_summary import capture_summary, review_checks, tunnel_summary
    from fwmigrate.tsf.readable_logs import vpn_sessions
    from fwmigrate.tsf.vpn_stages import stages

    categories = sorted({r["Category"] for r in rows})
    levels = sorted({r["Level"] for r in rows})
    cat_counts = Counter(r["Category"] for r in rows)
    ordered_timeline = sorted(rows, key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"], r["Line"]))
    conv_groups = [
        {**g, "Events": g["Events"][:100]}
        for g in conversations(rows)
    ]

    return {
        "success": True,
        "scan_id": scan_id,
        "session_id": session_id,
        "total_rows": len(rows),
        "limited": limited,
        "source_files": sorted({r["File"] for r in rows}),
        "categories": categories,
        "levels": levels,
        "category_counts": [{"category": k, "count": v} for k, v in cat_counts.most_common()],
        "vpn_sessions": vpn_sessions(rows),
        "findings": findings(rows)[:2000],
        "grouped_observations": summarize(rows),
        "trace_groups": trace_groups(rows),
        "vpn_stages": stages(rows)[:2000],
        "capture_summary": capture_summary(rows),
        "tunnel_summary": tunnel_summary(rows),
        "review_checks": review_checks(rows),
        "conversations": conv_groups,
        "timeline_preview": ordered_timeline[:250],
        "raw_preview": [{"File": r["File"], "Line": r["Line"], "Event": r["Event"], "Text": r["Text"]} for r in rows[:100]],
    }


def evaluate_tsf_health(idx: Any) -> dict[str, Any]:
    from fwmigrate.tsf.health import analyze as analyze_health

    rows, scanned, skipped = analyze_health(idx)
    lifecycle = None
    panos_row = next(
        (r for r in rows if r.get("Metric") == "PAN-OS version" and r.get("Value") not in ("", "Unknown")),
        None,
    )
    if panos_row is not None:
        eval_res = evaluate_paloalto_lifecycle(
            panos_row["Value"],
            is_exact_version=True,
            cache_only=True,
        )
        lifecycle = build_paloalto_lifecycle_card(eval_res)
    return {
        "success": True,
        "rows": rows,
        "scanned": scanned,
        "skipped": skipped,
        "lifecycle": lifecycle,
    }


def export_tsf_health_report(idx: Any, *, fmt: str = "excel", customer: str = "") -> ArtifactResult:
    from fwmigrate.tsf.health import analyze as analyze_health
    from fwmigrate.tsf.health_exports import excel_report, pdf_report, word_report

    exporters = {
        "excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
        "word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        "pdf": (pdf_report, "pdf", "application/pdf"),
    }
    normalized_fmt = str(fmt or "excel").strip().lower()
    if normalized_fmt not in exporters:
        raise ValidationError("Unsupported export format.")
    rows, scanned, skipped = analyze_health(idx)
    fn, ext, mime = exporters[normalized_fmt]
    data = fn(rows, scanned, skipped, str(customer or "")[:200])
    return ArtifactResult(filename=f"health_report.{ext}", mimetype=mime, content=data)


def search_tsf_events(idx: Any, *, path_filter: str = "show_log_system", query: str = "") -> dict[str, Any]:
    from fwmigrate.tsf.smart_search import search as smart_search_run

    cleaned = query.strip()
    if not cleaned:
        raise ValidationError("Enter event keywords.")
    rows, stats = smart_search_run(idx, cleaned, path_filter=path_filter, context=5)
    events: list[dict[str, Any]] = []
    hourly: Counter[str] = Counter()
    level_set: set[str] = set()
    for row in rows:
        text = row["Text"]
        m = _EVENT_TS_RE.search(text)
        stamp = ""
        if m:
            try:
                stamp = datetime.fromisoformat(m.group(0).replace("/", "-")).isoformat(sep=" ")
            except ValueError:
                stamp = ""
        lvl_m = _EVENT_LVL_RE.search(text)
        level_hint = lvl_m.group(0).lower() if lvl_m else "unknown"
        level_set.add(level_hint)
        if stamp:
            hourly[stamp[:13]] += 1
        events.append({**row, "Timestamp": stamp, "Level hint": level_hint})
    events.sort(key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"]))
    return {
        "success": True,
        "events": events,
        "stats": stats,
        "levels": sorted(level_set),
        "hourly_counts": [{"hour": h, "count": hourly[h]} for h in sorted(hourly)],
    }
