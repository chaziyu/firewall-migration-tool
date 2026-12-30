"""Measure FortiGate application-layer performance, stage call counts, and snapshots."""

from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import sys
from time import perf_counter
import tracemalloc
from unittest.mock import patch

from fwmigrate.application.contracts import SourceInput
from fwmigrate.application.dependencies import build_application_dependencies
from fwmigrate.application.source.analysis import SourceAnalysisService
from fwmigrate.application.source.export import SourceExportService
from fwmigrate.application.source.intake import SourceIntakeService
from fwmigrate.application.source.preview import SourcePreviewService
from fwmigrate.application.source.session import SourceSessionCoordinator
from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore, SourceSessionStore
from fwmigrate.source_reporting import ExcelExportProfile, source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from scripts.benchmarks.fortigate_validation_snapshot import DEFAULT_CASES, ROOT, sources


def _make_deps():
    register_builtin_source_reporters()
    cache = AnalysisCache(max_entries=16, max_bytes=64 * 1024 * 1024)
    sealed = SealedSourceStore(max_entries=16, max_bytes=16 * 1024 * 1024)
    sessions = SourceSessionStore(max_entries=1024)
    coordinator = SourceSessionCoordinator(
        analysis_cache=cache,
        sealed_source_store=sealed,
        source_session_store=sessions,
    )
    return build_application_dependencies(
        source_reporters=source_reporters,
        analysis_cache=cache,
        sealed_source_store=sealed,
        source_session_store=sessions,
        session_coordinator=coordinator,
    )


def _measure(operation, warmup: int, repeat: int) -> dict:
    for _ in range(warmup):
        operation()
    samples = []
    for _ in range(repeat):
        start = perf_counter()
        operation()
        samples.append((perf_counter() - start) * 1000)
    tracemalloc.start()
    try:
        operation()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    try:
        import psutil

        rss = psutil.Process().memory_info().rss
    except (ImportError, OSError):
        rss = None
    ordered = sorted(samples)
    return {
        "median_ms": round(statistics.median(samples), 3),
        "p95_ms": round(ordered[min(repeat - 1, int(0.95 * repeat))], 3),
        "samples_ms": [round(s, 3) for s in samples],
        "python_heap_peak_bytes": peak,
        "process_rss_bytes": rss,
    }


def _stage_counts(source_text: str, name: str) -> dict[str, dict[str, int]]:
    from fwmigrate.vendors.fortigate import source_report

    deps = _make_deps()
    intake = SourceIntakeService(deps)
    preview = SourcePreviewService(deps)
    analysis_svc = SourceAnalysisService(deps)
    export_svc = SourceExportService(deps)
    raw = source_text.encode("utf-8")
    session_id = f"bench-{name}"
    targets = [
        "parse_fortigate_config",
        "extract_fortigate_config",
        "build_derived_views",
        "validate_config",
    ]
    with ExitStack() as stack:
        mocks = {t: stack.enter_context(patch.object(source_report, t, wraps=getattr(source_report, t))) for t in targets}
        cold = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=raw, filename=f"{name}.conf", session_id=session_id, use_cache=True))
        cold_counts = {k: v.call_count for k, v in mocks.items()}

        warm = intake.analyze(SourceInput(vendor="fortigate", raw_bytes=raw, filename=f"{name}.conf", session_id=session_id, use_cache=True))
        preview.build_preview(warm, defer_details=True)
        preview.build_section(warm, "addresses")
        preview.build_section(warm, "policies")
        preview.build_section_page(warm, "addresses", {"offset": 0, "limit": 50, "search": ""})
        analysis_svc.analyze_objects(warm, "duplicates")
        analysis_svc.analyze_objects(warm, "usage")
        analysis_svc.search_where_used(warm, "all")
        export_svc.export_excel(warm, profile=ExcelExportProfile.FAST)
        export_svc.export_excel(warm, profile=ExcelExportProfile.FULL)
        total_counts = {k: v.call_count for k, v in mocks.items()}
        warm_delta = {k: total_counts[k] - cold_counts[k] for k in targets}
        return {"cold": cold_counts, "warm_reuse_delta": warm_delta, "cold_cache_hit": cold.cache_hit, "warm_cache_hit": warm.cache_hit}


def _strip_nondeterministic(obj):
    if isinstance(obj, dict):
        return {
            k: _strip_nondeterministic(v)
            for k, v in obj.items()
            if k not in {"evidence_id", "lifecycle", "diagnostics"}
        }
    if isinstance(obj, list):
        return [_strip_nondeterministic(v) for v in obj]
    return obj


def _snapshot_case(name: str, source_text: str) -> dict:
    deps = _make_deps()
    intake = SourceIntakeService(deps)
    preview = SourcePreviewService(deps)
    analysis_svc = SourceAnalysisService(deps)
    export_svc = SourceExportService(deps)
    raw = source_text.encode("utf-8")
    entry = intake.analyze(
        SourceInput(vendor="fortigate", raw_bytes=raw, filename=f"{name}.conf", session_id=f"snap-{name}", use_cache=True)
    )
    deferred = preview.build_preview(entry, defer_details=True)
    addr_page = preview.build_section_page(entry, "addresses", {"offset": 0, "limit": 50, "search": ""})
    pol_page = preview.build_section_page(entry, "policies", {"offset": 0, "limit": 50, "search": ""})
    usage = analysis_svc.analyze_objects(entry, "usage", offset=0, limit=50)
    dups = analysis_svc.analyze_objects(entry, "duplicates", offset=0, limit=50)
    fast_xlsx = export_svc.export_excel(entry, profile=ExcelExportProfile.FAST)
    full_xlsx = export_svc.export_excel(entry, profile=ExcelExportProfile.FULL)
    return {
        "source_digest": entry.source_digest,
        "deferred_sections": deferred.get("deferred_sections"),
        "summary_objects": deferred.get("summary", {}).get("objects"),
        "summary_validation": deferred.get("summary", {}).get("validation"),
        "addresses_page_total": addr_page["total"],
        "addresses_page_sha256": hashlib.sha256(json.dumps(addr_page["rows"], sort_keys=True, default=str).encode("utf-8")).hexdigest(),
        "policies_page_total": pol_page["total"],
        "policies_page_sha256": hashlib.sha256(json.dumps(pol_page["rows"], sort_keys=True, default=str).encode("utf-8")).hexdigest(),
        "usage_total": usage.get("total"),
        "usage_sha256": hashlib.sha256(json.dumps(_strip_nondeterministic(usage.get("results", [])), sort_keys=True, default=str).encode("utf-8")).hexdigest(),
        "duplicates_total": dups.get("total"),
        "duplicates_sha256": hashlib.sha256(json.dumps(_strip_nondeterministic(dups.get("results", [])), sort_keys=True, default=str).encode("utf-8")).hexdigest(),
        "excel_fast_filename": fast_xlsx.filename,
        "excel_fast_bytes": len(fast_xlsx.content),
        "excel_full_filename": full_xlsx.filename,
        "excel_full_bytes": len(full_xlsx.content),
    }


def capture(names: tuple[str, ...], warmup: int, repeat: int, *, include_snapshot: bool = False) -> tuple[dict, dict | None]:
    cases = {}
    snapshots = {}
    for name, source_text in sources(ROOT, names).items():
        raw = source_text.encode("utf-8")
        session_id = f"bench-{name}"
        deps = _make_deps()
        intake = SourceIntakeService(deps)
        preview = SourcePreviewService(deps)
        analysis_svc = SourceAnalysisService(deps)
        export_svc = SourceExportService(deps)

        def _cold_intake():
            d = _make_deps()
            return SourceIntakeService(d).analyze(
                SourceInput(vendor="fortigate", raw_bytes=raw, filename=f"{name}.conf", session_id=session_id, use_cache=True)
            )

        warm_entry = intake.analyze(
            SourceInput(vendor="fortigate", raw_bytes=raw, filename=f"{name}.conf", session_id=session_id, use_cache=True)
        )
        digest = warm_entry.source_digest

        cases[name] = {
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "stage_counts": _stage_counts(source_text, name),
            "intake_cold": _measure(_cold_intake, warmup=1, repeat=max(3, min(repeat, 5))),
            "intake_warm": _measure(
                lambda: intake.analyze(SourceInput(vendor="fortigate", raw_bytes=raw, filename=f"{name}.conf", session_id=session_id, use_cache=True)),
                warmup, repeat,
            ),
            "intake_digest": _measure(
                lambda: intake.analyze(SourceInput(vendor="fortigate", source_digest=digest, session_id=session_id, use_cache=True)),
                warmup, repeat,
            ),
            "preview_deferred": _measure(lambda: preview.build_preview(warm_entry, defer_details=True), warmup, repeat),
            "section_addresses": _measure(lambda: preview.build_section(warm_entry, "addresses"), warmup, repeat),
            "section_policies": _measure(lambda: preview.build_section(warm_entry, "policies"), warmup, repeat),
            "page_addresses": _measure(lambda: preview.build_section_page(warm_entry, "addresses", {"offset": 0, "limit": 50, "search": ""}), warmup, repeat),
            "page_addresses_search": _measure(lambda: preview.build_section_page(warm_entry, "addresses", {"offset": 0, "limit": 50, "search": "10."}), warmup, repeat),
            "objects_duplicates": _measure(lambda: analysis_svc.analyze_objects(warm_entry, "duplicates"), warmup, repeat),
            "objects_usage": _measure(lambda: analysis_svc.analyze_objects(warm_entry, "usage"), warmup, repeat),
            "where_used": _measure(lambda: analysis_svc.search_where_used(warm_entry, "all"), warmup, repeat),
            "excel_fast": _measure(lambda: export_svc.export_excel(warm_entry, profile=ExcelExportProfile.FAST), warmup, repeat),
            "excel_full": _measure(lambda: export_svc.export_excel(warm_entry, profile=ExcelExportProfile.FULL), warmup, repeat),
            "cache_stats": deps.session_coordinator.stats(),
        }
        if include_snapshot:
            snapshots[name] = _snapshot_case(name, source_text)

    metrics = {
        "schema_version": 1,
        "python": sys.version,
        "platform": platform.platform(),
        "hash_seed": os.getenv("PYTHONHASHSEED"),
        "warmup": warmup,
        "repeat": repeat,
        "cases": cases,
    }
    snap = {"schema_version": 1, "cases": snapshots} if include_snapshot else None
    return metrics, snap


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", nargs="+", default=list(DEFAULT_CASES))
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--snapshot-output", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    metrics, snap = capture(tuple(args.fixtures), args.warmup, args.repeat, include_snapshot=args.snapshot_output is not None)
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        comparison: dict[str, dict[str, float]] = {}
        for name, case in metrics["cases"].items():
            prev = baseline["cases"][name]
            comparison[name] = {
                k: round((case[k]["median_ms"] / prev[k]["median_ms"] - 1) * 100, 2)
                for k in (
                    "intake_cold", "intake_warm", "intake_digest", "preview_deferred",
                    "section_addresses", "section_policies", "page_addresses",
                    "page_addresses_search", "objects_duplicates", "objects_usage",
                    "where_used", "excel_fast", "excel_full",
                )
                if k in prev and prev[k]["median_ms"] > 0
            }
        metrics["comparison"] = comparison
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(metrics, indent=2))
    if args.snapshot_output and snap is not None:
        args.snapshot_output.parent.mkdir(parents=True, exist_ok=True)
        args.snapshot_output.write_text(json.dumps(snap, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
