"""Measure FortiGate source-model imports, extraction and reporting on synthetic data.

Run in a fresh process for each sample. Timings under tracemalloc include its
overhead. Peak memory covers Python allocations, excluding native allocations.
"""

from __future__ import annotations

import importlib
import io
import json
import statistics
import time
import tracemalloc


def synthetic_source() -> str:
    lines = ["config vdom"]
    for vdom in range(3):
        lines.extend([f"edit v{vdom}", "config firewall address"])
        for index in range(1000):
            lines.extend([
                f"edit addr-{index}",
                f"set subnet 10.{vdom}.{index // 256}.{index % 256} 255.255.255.255",
                "next",
            ])
        lines.extend(["end", "next"])
    return "\n".join([*lines, "end"])


def measure() -> dict[str, float | int]:
    start = time.perf_counter()
    importlib.import_module("fwmigrate.vendors.fortigate.model.source")
    import_ms = (time.perf_counter() - start) * 1000

    from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
    from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    source = synthetic_source()
    tree = parse_fortigate_config(source)
    extract_fortigate_config(tree)
    extraction = []
    for _ in range(5):
        start = time.perf_counter()
        extract_fortigate_config(tree)
        extraction.append((time.perf_counter() - start) * 1000)

    reporter = FortiGateSourceReporter()
    tracemalloc.start()
    try:
        start = time.perf_counter()
        analysis = reporter.analyze_source(source)
        analysis_ms = (time.perf_counter() - start) * 1000
        start = time.perf_counter()
        reporter.build_preview(analysis)
        preview_ms = (time.perf_counter() - start) * 1000
        start = time.perf_counter()
        reporter.export_excel(analysis, io.BytesIO(), profile="fast", source_name="synthetic.conf")
        export_ms = (time.perf_counter() - start) * 1000
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return {
        "import_ms": import_ms,
        "extract_ms": statistics.median(extraction),
        "analysis_ms": analysis_ms,
        "preview_ms": preview_ms,
        "export_ms": export_ms,
        "peak_bytes": peak,
    }


if __name__ == "__main__":
    print(json.dumps(measure()))
