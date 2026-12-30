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
from fwmigrate.vendors.fortigate.extraction import (
    common,
    evaluation,
    source_inventory,
    source_metadata,
)
from fwmigrate.vendors.fortigate.extraction.coverage import (
    build_typed_source_identity_index,
    build_typed_source_inventory,
)
from fwmigrate.vendors.fortigate.extraction.extractor import extract_fortigate_config
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.nodes import ConfigNode, EditNode, FortiGateConfigTree
from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter


def synthetic_source(shape: str, count: int) -> str:
    if shape == "native-vdom":
        lines = [
            "#config-version=FGTTEST-7.2.13-FW-build1234-260101:opmode=0:vdom=1:user=synthetic",
            "#conf_file_ver=123456789", "#buildno=1234", "#global_vdom=1",
            "config global", "config system interface", "edit wan",
            "set type physical", "next", "end", "end", "config vdom",
        ]
        for domain in range(count):
            lines.extend([
                f"edit v{domain}", "config firewall address", "edit sample",
                "set subnet 192.0.2.0 255.255.255.0", "next", "end",
                "config vpn ipsec phase1-interface", "edit branch", "set interface wan",
                "next", "end", "config vpn ipsec phase2-interface", "edit child",
                "set phase1name branch", "next", "end", "next",
            ])
        return "\n".join([*lines, "end"])
    if shape in {"mixed-scale", "nested"}:
        lines = ["config vdom"]
        for domain in range(2):
            lines.append(f"edit v{domain}")
            if shape == "mixed-scale":
                lines.append("config firewall address")
                for index in range(count):
                    lines.extend([f"edit a{index}", "set subnet 192.0.2.1 255.255.255.255", "next"])
                lines.extend(["end", "config firewall service custom"])
                for index in range(count):
                    lines.extend([f"edit s{index}", "set tcp-portrange 443", "next"])
                lines.extend(["end", "config firewall policy"])
                for index in range(count):
                    lines.extend([f"edit {index + 1}", f"set srcaddr a{index}", f"set service s{index}", "next"])
                lines.extend(["end", "config firewall address"])
                for index in range(count):
                    lines.extend([f"edit a{index}", "set comment updated", "next"])
                lines.append("end")
            else:
                lines.append("config system dhcp server")
                for index in range(count):
                    lines.extend([f"edit {index + 1}", "config ip-range",
                                  "edit 1", "set start-ip 192.0.2.1", "next", "end",
                                  "config reserved-address", "edit 1",
                                  "set ip 192.0.2.2", "next", "end", "next"])
                lines.append("end")
            lines.append("next")
        lines.append("end")
        return "\n".join(lines)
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
    cache_write_codes = {
        evaluation.CommandEvaluationCache.put.__code__, evaluation.CommandEvaluationCache.put_sequence.__code__,
    }

    def profile(frame, event, value):
        code = frame.f_code
        if code in cache_codes and event == "return":
            counts["cache_miss" if value is None else "cache_hit"] += 1
        if code in cache_write_codes and event == "call":
            counts["cache_entries_written"] += 1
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
    extraction, analysis, parsing, coverage = [], [], [], []
    first_sample = {}
    reporter = FortiGateSourceReporter()
    for sample in range(samples + 1):
        start = time.perf_counter()
        tree = parse_fortigate_config(source)
        parsed = time.perf_counter()
        result = extract_fortigate_config(tree)
        finished = time.perf_counter()
        typed_inventory = build_typed_source_inventory(result.config)
        identity_index = build_typed_source_identity_index(typed_inventory)
        coverage_finished = time.perf_counter()
        records = len(result.source_objects)
        del result, tree, typed_inventory, identity_index
        start_analysis = time.perf_counter()
        analyzed = reporter.analyze_source(source)
        end_analysis = time.perf_counter()
        del analyzed
        if sample == 0:
            first_sample = {
                "parse": (parsed - start) * 1000,
                "extract": (finished - parsed) * 1000,
                "coverage": (coverage_finished - finished) * 1000,
                "analysis": (end_analysis - start_analysis) * 1000,
            }
        if sample:
            parsing.append((parsed - start) * 1000)
            extraction.append((finished - parsed) * 1000)
            coverage.append((coverage_finished - finished) * 1000)
            analysis.append((end_analysis - start_analysis) * 1000)
    memory = process.memory_info()
    result = {"shape": shape, "count": count, "source_bytes": len(source.encode()), "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
              "source_records": records, "parse_ms": parsing, "extract_ms": extraction, "analysis_ms": analysis,
              "process_peak_rss_bytes": getattr(memory, "peak_wset", memory.rss),
              "rss_is_peak": hasattr(memory, "peak_wset")}
    result["summary_ms"] = {
        name: {"median": statistics.median(values), "min": min(values), "max": max(values)}
        for name, values in (("parse", parsing), ("extract", extraction), ("coverage", coverage), ("analysis", analysis))
    }
    result["coverage_ms"] = coverage
    result["first_sample_ms"] = first_sample
    if instrument:
        result["instrumented"] = _instrument(source)
        result["instrumentation_ratio"] = result["instrumented"]["elapsed_ms"] / statistics.median(extraction)
    return result


def measure_index_depth(depth: int, samples: int) -> dict:
    """Measure index construction for alternating nested config and edit blocks."""
    node = ConfigNode("leaf")
    for level in range(depth):
        node = ConfigNode(f"level-{level}", children=[node],
                          edits=[EditNode("item", children=[ConfigNode("sibling")])])
    tree = FortiGateConfigTree(configs=[node])
    elapsed = []
    for sample in range(samples + 1):
        start = time.perf_counter()
        index = SectionIndex.build(tree)
        duration = (time.perf_counter() - start) * 1000
        if sample:
            elapsed.append(duration)
    return {"depth": depth, "entries": len(index.entries), "samples_ms": elapsed,
            "median_ms": statistics.median(elapsed), "min_ms": min(elapsed), "max_ms": max(elapsed)}


def measure_metadata_scopes(count: int, samples: int) -> dict:
    """Time native-backup evidence lookup independently of index construction."""
    tree = parse_fortigate_config(synthetic_source("native-vdom", count))
    index = SectionIndex.build(tree)
    elapsed = []
    for sample in range(samples + 1):
        start = time.perf_counter()
        metadata = source_metadata.capture_source_metadata(tree, index=index)
        duration = (time.perf_counter() - start) * 1000
        if sample:
            elapsed.append(duration)
    return {"scopes": count, "recognized_scopes": len(metadata.native_backup_vdoms),
            "samples_ms": elapsed, "median_ms": statistics.median(elapsed),
            "min_ms": min(elapsed), "max_ms": max(elapsed)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shape", choices=("single", "multi-vdom", "repeated", "mixed", "mixed-scale", "nested"), default="mixed")
    parser.add_argument("--count", type=int, default=1000)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--instrument", action="store_true")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--index-depth", type=int)
    parser.add_argument("--metadata-scopes", type=int)
    args = parser.parse_args()
    if args.count < 1 or args.samples < 1:
        parser.error("count and samples must be positive")
    if args.index_depth is not None or args.metadata_scopes is not None:
        size = args.index_depth if args.index_depth is not None else args.metadata_scopes
        if size < 1:
            parser.error("index depth or scope count must be positive")
        result = (measure_index_depth(size, args.samples) if args.index_depth is not None
                  else measure_metadata_scopes(size, args.samples))
        output = json.dumps(result, indent=2) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return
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
