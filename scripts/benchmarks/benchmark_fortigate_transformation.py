"""Measure FortiGate transformation analysis on repository synthetic fixtures."""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import statistics
import sys
import tracemalloc
from pathlib import Path
from time import perf_counter
from typing import Any

from scripts.benchmarks.fortigate_transformation_snapshot import DEFAULT_FIXTURES
from scripts.benchmarks.fortigate_relationships_snapshot import _plain


def _rss_bytes() -> int | None:
    try:
        import psutil
        return psutil.Process().memory_info().rss
    except (ImportError, OSError):
        return None


def _measure(root: Path, fixture: str, warmup: int, repeat: int) -> dict[str, Any]:
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
    from fwmigrate.vendors.fortigate.reporting.service_projection import project_service_rows

    source = (root / "tests/fixtures/fortigate" / fixture).read_text(encoding="utf-8")
    reporter = FortiGateSourceReporter()

    def analyze() -> tuple[Any, int]:
        analysis = reporter.analyze_source(source)
        derived = analysis.derived
        payload = _plain({
            "effective_values": derived.effective_values,
            "nat": derived.nat,
            "central_nat": derived.central_nat,
            "vpn": derived.vpn,
            "services": derived.services,
            "broken_references": derived.broken_references,
        })
        return analysis, len(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())

    for _ in range(warmup):
        analyze()
    samples: list[float] = []
    peak_heap = 0
    output_bytes = 0
    for _ in range(repeat):
        tracemalloc.start()
        started = perf_counter()
        analysis, output_bytes = analyze()
        samples.append((perf_counter() - started) * 1000)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_heap = max(peak_heap, peak)
    ordered = sorted(samples)
    return {
        "fixture": fixture,
        "fixture_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "source_bytes": len(source.encode()),
        "sample_count": len(samples),
        "warmups": warmup,
        "median_ms": statistics.median(samples),
        "p95_ms": ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))],
        "python_heap_peak_bytes": peak_heap,
        "process_rss_bytes_after_sample": _rss_bytes(),
        "serialized_transform_output_bytes": output_bytes,
        "transformation_counts": {
            "effective_values": len(analysis.derived.effective_values),
            "nat": len(analysis.derived.nat),
            "central_nat": len(analysis.derived.central_nat),
            "vpn_phase2": len(analysis.derived.vpn.phase2),
            "vpn_issues": len(analysis.derived.vpn.issues),
            "services": len(project_service_rows(analysis.derived.services)[0]),
            "service_groups": len(project_service_rows(analysis.derived.services)[1]),
            "analysis_work": dict(analysis.derived.transformation_context.work_counts),
            "memo_entries_after_analysis": len(analysis.derived.transformation_context.vpn_group_ranges),
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--fixtures", nargs="*", default=list(DEFAULT_FIXTURES))
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.warmup < 0 or args.repeat < 3:
        parser.error("--warmup must be nonnegative and --repeat at least 3")
    result = {
        "schema_version": 1,
        "python": sys.version,
        "platform": platform.platform(),
        "native_fortigate_extension": True,
        "warmups": args.warmup,
        "repeat": args.repeat,
        "fixtures": [_measure(args.root.resolve(), name, args.warmup, args.repeat) for name in args.fixtures],
    }
    payload = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
