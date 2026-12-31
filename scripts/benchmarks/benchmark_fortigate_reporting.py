"""Measure FortiGate reporting performance, memory and work counts on synthetic inputs."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import statistics
import sys
from time import perf_counter
import tracemalloc
from unittest.mock import patch

from scripts.benchmarks.fortigate_validation_snapshot import DEFAULT_CASES, ROOT, sources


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
        "median_ms": statistics.median(samples),
        "p95_ms": ordered[min(repeat - 1, int(0.95 * repeat))],
        "samples_ms": samples,
        "python_heap_peak_bytes": peak,
        "process_rss_bytes": rss,
    }


def _work_counts(analysis) -> dict[str, int]:
    from fwmigrate.vendors.fortigate.reporting import context as reporting_context
    from fwmigrate.vendors.fortigate.extraction import result as extraction_result
    from fwmigrate.vendors.fortigate.transform import transformer
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    targets = [
        (reporting_context, "ValidationIssueIndex"),
        (reporting_context, "policy_nat_entries"),
        (transformer, "classify_address"),
        (extraction_result, "calculate_coverage"),
    ]
    fresh = analysis
    with ExitStack() as stack:
        mocks = {}
        for module, name in targets:
            if hasattr(module, name):
                mocks[f"{module.__name__.rsplit('.', 1)[-1]}.{name}"] = stack.enter_context(
                    patch.object(module, name, wraps=getattr(module, name))
                )
        reporter.build_preview(fresh, defer_details=True)
        out_fast = io.BytesIO()
        reporter.export_excel(fresh, out_fast, profile="fast", source_name="bench")
        out_full = io.BytesIO()
        reporter.export_excel(fresh, out_full, profile="full", source_name="bench")
        return {k: v.call_count for k, v in mocks.items()}


def capture(names: tuple[str, ...], warmup: int, repeat: int) -> dict:
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    reporter = FortiGateSourceReporter()
    cases = {}
    for name, source in sources(ROOT, names).items():
        analysis = reporter.analyze_source(source)
        cases[name] = {
            "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "work_counts": _work_counts(analysis),
            "preview_full": _measure(lambda: reporter.build_preview(analysis, defer_details=False), warmup, repeat),
            "preview_deferred": _measure(lambda: reporter.build_preview(analysis, defer_details=True), warmup, repeat),
            "detail_addresses": _measure(
                lambda: reporter.build_preview(analysis, detail_section="addresses"), warmup, repeat
            ),
            "detail_policies": _measure(
                lambda: reporter.build_preview(analysis, detail_section="policies"), warmup, repeat
            ),
            "detail_source_inventory": _measure(
                lambda: reporter.build_preview(analysis, detail_section="source_inventory"), warmup, repeat
            ),
            "excel_fast": _measure(
                lambda: reporter.export_excel(analysis, io.BytesIO(), profile="fast", source_name=name),
                warmup,
                repeat,
            ),
            "excel_full": _measure(
                lambda: reporter.export_excel(analysis, io.BytesIO(), profile="full", source_name=name),
                warmup,
                repeat,
            ),
        }
    return {
        "schema_version": 1,
        "python": sys.version,
        "platform": platform.platform(),
        "hash_seed": os.getenv("PYTHONHASHSEED"),
        "warmup": warmup,
        "repeat": repeat,
        "cases": cases,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", nargs="+", default=list(DEFAULT_CASES))
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--compare", type=Path)
    args = parser.parse_args()
    if args.warmup < 0 or args.repeat < 3:
        parser.error("warmup must be nonnegative and repeat at least 3")
    result = capture(tuple(args.fixtures), args.warmup, args.repeat)
    if args.compare:
        baseline = json.loads(args.compare.read_text(encoding="utf-8"))
        comparison: dict[str, dict[str, float]] = {}
        for name, case in result["cases"].items():
            prev = baseline["cases"][name]
            if prev["source_sha256"] != case["source_sha256"]:
                raise SystemExit("Fixture hash differs: " + name)
            comparison[name] = {
                metric: round((case[metric]["median_ms"] / prev[metric]["median_ms"] - 1) * 100, 2)
                for metric in (
                    "preview_full",
                    "preview_deferred",
                    "detail_addresses",
                    "detail_policies",
                    "detail_source_inventory",
                    "excel_fast",
                    "excel_full",
                )
                if prev[metric]["median_ms"] > 0
            }
        result["comparison"] = comparison
    payload = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
