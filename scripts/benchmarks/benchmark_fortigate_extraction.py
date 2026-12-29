"""Benchmark FortiGate extraction using synthetic source only.

Detailed instrumentation runs separately from timed samples. Timings are
inclusive and must not be added together. Output contains counts and hashes,
never configuration values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import sys
import time
from collections import Counter, defaultdict
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import psutil
from pydantic import BaseModel

from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.vendors.fortigate import command_evaluator
from fwmigrate.vendors.fortigate.extraction import common, evaluation, source_inventory, source_metadata
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def synthetic_source(shape: str, count: int) -> str:
    if shape == "mixed":
        lines = ["config global", "config system global", "set hostname synthetic", "end", "end", "config vdom"]
        for domain in ("a", "b"):
            lines.extend([f"edit {domain}", "config firewall address", "edit shared", "set subnet 192.0.2.1 255.255.255.255", "next", "end",
                          "config firewall address6", "edit shared", "set ip6 2001:db8::/64", "next", "end",
                          "config system sdwan", "set status enable", "config members", "edit 1", "set interface wan1", "next", "end", "end",
                          "config vpn ipsec phase1-interface", "edit tunnel", "set interface wan1", "next", "end",
                          "config firewall address", "edit shared", "set comment updated", "next", "end", "next"])
        lines.extend(["end", "config firewall unknown-synthetic", "edit 1", "set future value", "next", "end",
                      "config system mystery", "config nested", "config child", "set future value", "end", "end", "end",
                      "config firewall address", "edit malformed", "set subnet invalid", "unset comment", "next", "end"])
        return "\n".join(lines)
    domains = 3 if shape == "multi-vdom" else 1
    lines = ["config vdom"] if domains > 1 else []
    for domain in range(domains):
        if domains > 1:
            lines.append(f"edit v{domain}")
        lines.append("config firewall address")
        for index in range(count):
            lines.extend([f"edit addr-{index}", f"set subnet 10.{domain}.{index // 256 % 256}.{index % 256} 255.255.255.255", "next"])
        lines.append("end")
        if shape == "repeated":
            lines.append("config firewall address")
            for index in range(count):
                lines.extend([f"edit addr-{index}", "set comment updated", "next"])
            lines.append("end")
        if domains > 1:
            lines.append("next")
    if domains > 1:
        lines.append("end")
    return "\n".join(lines)


def _instrument(source: str) -> dict:
    counts = Counter()
    elapsed = defaultdict(float)
    active = {}
    methods = {
        SectionIndex.build.__func__.__code__: "index_build",
        evaluation._evaluate_section_commands.__code__: "section_evaluation",
        command_evaluator.evaluate_commands.__code__: "command_evaluation",
        common.source_model_kwargs.__code__: "field_mapping",
        source_inventory.capture_source_objects.__code__: "source_inventory",
        source_metadata.capture_source_metadata.__code__: "source_metadata",
        BaseModel.__init__.__code__: "model_constructor",
    }
    cache_codes = {
        evaluation.CommandEvaluationCache.get.__code__, evaluation.CommandEvaluationCache.get_sequence.__code__,
    }

    def profile(frame, event, value):
        code = frame.f_code
        if code in cache_codes and event == "return":
            counts["cache_miss" if value is None else "cache_hit"] += 1
        name = methods.get(code)
        if name is None:
            return
        if event == "call":
            counts[name] += 1
            active[id(frame)] = time.perf_counter()
            if name == "command_evaluation":
                commands = frame.f_locals.get("commands")
                if hasattr(commands, "__len__"):
                    counts["sized_commands_evaluated"] += len(commands)
        elif event == "return" and id(frame) in active:
            elapsed[name] += (time.perf_counter() - active.pop(id(frame))) * 1000

    def lookup_wrapper(original):
        def lookup(index, path):
            candidates = index.by_name.get(path, ())
            counts["index_lookups"] += 1
            counts["index_candidates"] += len(candidates)
            counts["non_exact_path_candidates"] += sum(item.source_path != path for item in candidates)
            return original(index, path)
        return lookup

    previous = sys.getprofile()
    metrics = SourceReportMetrics()
    with ExitStack() as patches:
        for method in ("iter_edits", "iter_configs"):
            patches.enter_context(patch.object(SectionIndex, method, lookup_wrapper(getattr(SectionIndex, method))))
        try:
            tree = parse_fortigate_config(source)
            start = time.perf_counter()
            sys.setprofile(profile)
            result = extract_fortigate_config(tree, metrics=metrics)
        finally:
            sys.setprofile(previous)
        total = (time.perf_counter() - start) * 1000
    return {"elapsed_ms": total, "counts": dict(counts), "inclusive_ms": dict(elapsed),
            "extraction_stages": {stage.stage: stage.duration_ms for stage in metrics.stages},
            "typed_objects": metrics.metadata["typed_object_count"], "source_records": len(result.source_objects)}


def measure(shape: str, count: int, samples: int, instrument: bool) -> dict:
    source = synthetic_source(shape, count)
    process = psutil.Process()
    extraction, analysis, parsing = [], [], []
    reporter = FortiGateSourceReporter()
    for sample in range(samples + 1):
        start = time.perf_counter()
        tree = parse_fortigate_config(source)
        parsed = time.perf_counter()
        result = extract_fortigate_config(tree)
        finished = time.perf_counter()
        records = len(result.source_objects)
        del result, tree
        start_analysis = time.perf_counter()
        analyzed = reporter.analyze_source(source)
        end_analysis = time.perf_counter()
        del analyzed
        if sample:
            parsing.append((parsed - start) * 1000)
            extraction.append((finished - parsed) * 1000)
            analysis.append((end_analysis - start_analysis) * 1000)
    memory = process.memory_info()
    result = {"shape": shape, "count": count, "source_bytes": len(source.encode()), "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
              "source_records": records, "parse_ms": parsing, "extract_ms": extraction, "analysis_ms": analysis,
              "process_peak_rss_bytes": getattr(memory, "peak_wset", memory.rss),
              "rss_is_peak": hasattr(memory, "peak_wset")}
    if instrument:
        result["instrumented"] = _instrument(source)
        result["instrumentation_ratio"] = result["instrumented"]["elapsed_ms"] / statistics.median(extraction)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shape", choices=("single", "multi-vdom", "repeated", "mixed"), default="mixed")
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--instrument", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.count < 1 or args.samples < 1:
        parser.error("count and samples must be positive")
    result = {"python": platform.python_version(), "platform": platform.platform(), "pid": os.getpid(),
              "native_mode": os.environ.get("FWMIGRATE_NATIVE_MODE", "auto"),
              "native_evaluator_available": command_evaluator._NATIVE_EVALUATE_COMMANDS is not None,
              "measurement": measure(args.shape, args.count, args.samples, args.instrument)}
    output = json.dumps(result, indent=2) + "\n"
    if args.output:
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")


if __name__ == "__main__":
    main()
