"""Measure current Juniper analysis, preview, JSON and deferred sections without legacy monkeypatches."""
from __future__ import annotations

import argparse
import json
import statistics
from pathlib import Path
from time import perf_counter

from fwmigrate.source_reporting import SourceReportMetrics
from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
from fwmigrate.vendors.juniper_srx.web_report import build_juniper_preview
from scripts.benchmarks.benchmark_juniper_semantics import _realistic_source


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--commands", type=int, default=5000)
    parser.add_argument("--iterations", type=int, default=2)
    args = parser.parse_args()
    source = args.config.read_text(encoding="utf-8") if args.config else _realistic_source(args.commands)
    samples = []
    for _ in range(max(1, args.iterations)):
        metrics = SourceReportMetrics()
        start = perf_counter()
        result = extract_juniper_source(source, metrics=metrics)
        analysis_ms = (perf_counter() - start) * 1000
        start = perf_counter()
        preview = build_juniper_preview(result, defer_details=True)
        preview_ms = (perf_counter() - start) * 1000
        start = perf_counter()
        payload_bytes = len(json.dumps(preview, separators=(",", ":")).encode("utf-8"))
        json_ms = (perf_counter() - start) * 1000
        sections = {}
        for key, count in preview.get("deferred_sections", {}).items():
            if not count:
                continue
            start = perf_counter()
            rows = build_juniper_preview(result, detail_section=key)["rows"]
            sections[key] = {"ms": round((perf_counter() - start) * 1000, 2),
                             "count": len(rows), "expected_count": count}
        samples.append({"analysis_ms": analysis_ms, "preview_ms": preview_ms,
                        "json_ms": json_ms, "payload_bytes": payload_bytes,
                        "stages": [{"stage": item.stage, "ms": item.duration_ms} for item in metrics.stages],
                        "deferred_sections": sections})
    print(json.dumps({"input_bytes": len(source.encode("utf-8")), "samples": samples,
                      "median": {key: statistics.median(item[key] for item in samples)
                                 for key in ("analysis_ms", "preview_ms", "json_ms", "payload_bytes")}}, indent=2))


if __name__ == "__main__":
    main()
