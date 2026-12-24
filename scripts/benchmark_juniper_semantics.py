"""Compare Juniper source analysis before and after indexed semantic lookups."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
import tracemalloc
from pathlib import Path

from fwmigrate.source_reporting import SourceReportMetrics
from fwmigrate.vendors.juniper_srx import provenance
from fwmigrate.vendors.juniper_srx.handlers import policies
from fwmigrate.vendors.juniper_srx.source_analysis import extract_juniper_source
from fwmigrate.vendors.juniper_srx.web_report import build_juniper_preview


def _realistic_source(command_count: int) -> str:
    lines = [
        "set system host-name benchmark-srx",
        "set groups baseline system services ssh",
        "set groups baseline system syslog file messages any any",
        "set apply-groups baseline",
    ]
    index = 0
    while len(lines) < command_count:
        name = f"bench-{index}"
        lines.extend((
            f"set interfaces ge-0/0/{index % 48} unit {index % 256} family inet address 192.0.{index % 256}.1/24",
            f"set security zones security-zone trust interfaces ge-0/0/{index % 48}.{index % 256}",
            f"set security address-book global address {name} 198.51.{index % 256}.1/32",
            f"set security address-book global address-set {name}-group address {name}",
            f"set security policies from-zone trust to-zone untrust policy {name} match source-address {name}",
            f"set security policies from-zone trust to-zone untrust policy {name} match destination-address any",
            f"set security policies from-zone trust to-zone untrust policy {name} match application junos-http",
            f"set security policies from-zone trust to-zone untrust policy {name} then permit",
            f"set security nat source rule-set {name}-nat from zone trust",
            f"set security nat source rule-set {name}-nat rule {name} match source-address 192.0.{index % 256}.0/24",
            f"set security nat source rule-set {name}-nat rule {name} then source-nat interface",
            f"set security ike gateway {name}-gw address 203.0.{index % 256}.1",
            f"set security ipsec vpn {name}-vpn bind-interface st0.{index % 256}",
        ))
        index += 1
    return "\n".join(lines[:command_count]) + "\n"


def _hostname_stress(command_count: int) -> str:
    return "\n".join(f"set system host-name srx-{index}" for index in range(command_count)) + "\n"


def _prior_727k_hostname_workload() -> str:
    target_bytes, target_lines, command_count = 744_448, 19_404, 9_741
    commands = [f"set system host-name srx-{index}" for index in range(command_count)]
    comment_count = target_lines - command_count
    base_bytes = sum(map(len, commands)) + comment_count + target_lines
    padding = target_bytes - base_bytes
    per_line, remainder = divmod(padding, comment_count)
    comments = ["#" + "x" * (per_line + (index < remainder)) for index in range(comment_count)]
    source = "\n".join((*commands, *comments)) + "\n"
    assert len(source.encode("utf-8")) == target_bytes
    assert len(source.splitlines()) == target_lines
    return source


def _install_legacy_lookups():
    original_scalar = provenance.record_scalar_candidate
    original_append = provenance._append
    original_policy = policies._get_or_create_policy

    def legacy_append(history, field, candidate):
        entries = history.setdefault(field, [])
        identity = (candidate.field_key, candidate.value, candidate.target_path,
                    candidate.provenance.source_group_chain if candidate.provenance else ())
        if any((item.field_key, item.value, item.target_path,
                item.provenance.source_group_chain if item.provenance else ()) == identity
               and item.status == candidate.status for item in entries):
            return
        entries.append(candidate)

    def legacy_scalar(field_provenance, history, field, value, cmd, context=None):
        for previous in provenance.effective_candidates(history, field):
            provenance.mark_candidate_shadowed(previous)
        candidate = provenance._candidate(value, field, cmd, context=context)
        legacy_append(history, field, candidate)
        field_provenance[field] = candidate.provenance
        return candidate

    def legacy_policy(pol_list, name, scope="zone", from_zone=None, to_zone=None, index=None):
        return original_policy(pol_list, name, scope, from_zone, to_zone, index=None)

    scalar_bindings = []
    for module in tuple(sys.modules.values()):
        if module is not None and getattr(module, "record_scalar_candidate", None) is original_scalar:
            scalar_bindings.append(module)
            module.record_scalar_candidate = legacy_scalar
    provenance._append = legacy_append
    policies._get_or_create_policy = legacy_policy
    return original_scalar, original_append, original_policy, scalar_bindings


def _restore_lookups(originals):
    original_scalar, provenance._append, policies._get_or_create_policy, scalar_bindings = originals
    for module in scalar_bindings:
        module.record_scalar_candidate = original_scalar


def _measure(source: str, iterations: int, legacy: bool) -> dict[str, object]:
    originals = _install_legacy_lookups() if legacy else None
    try:
        analysis_ms, evaluation_ms, preview_ms, payload_sizes = [], [], [], []
        for _ in range(iterations):
            metrics = SourceReportMetrics()
            started = time.perf_counter()
            result = extract_juniper_source(source, metrics=metrics)
            analysis_ms.append((time.perf_counter() - started) * 1000)
            evaluation_ms.append(next(item.duration_ms for item in metrics.stages
                                      if item.stage == "juniper_command_evaluation"))
            started = time.perf_counter()
            report = build_juniper_preview(result, defer_details=True)
            preview_ms.append((time.perf_counter() - started) * 1000)
            payload_sizes.append(len(json.dumps(report, separators=(",", ":")).encode("utf-8")))

        tracemalloc.start()
        result = extract_juniper_source(source)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        return {
            "analysis_ms_median": round(statistics.median(analysis_ms), 2),
            "evaluation_ms_median": round(statistics.median(evaluation_ms), 2),
            "preview_ms_median": round(statistics.median(preview_ms), 2),
            "payload_bytes_median": int(statistics.median(payload_sizes)),
            "peak_memory_bytes": peak,
            "commands": len(result.config.unsupported_commands) + len(result.config.activation_directives)
                        + sum(1 for line in source.splitlines() if line.lstrip().startswith("set ")),
        }
    finally:
        if originals is not None:
            _restore_lookups(originals)


def benchmark(name: str, source: str, iterations: int) -> dict[str, object]:
    output = {"name": name, "input_bytes": len(source.encode("utf-8")), "source_lines": len(source.splitlines())}
    output["legacy"] = _measure(source, iterations, True)
    output["optimized"] = _measure(source, iterations, False)
    return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, help="Representative Juniper configuration supplied by the user")
    parser.add_argument("--sizes", nargs="+", type=int, default=[1_000, 5_000, 10_000, 20_000])
    parser.add_argument("--iterations", type=int, default=1)
    parser.add_argument("--only-727k", action="store_true", help="Run only the reproducible prior 727 KiB synthetic workload")
    args = parser.parse_args()
    results = [] if args.only_727k else [
        benchmark(f"realistic-{size}", _realistic_source(size), args.iterations) for size in args.sizes
    ]
    if not args.only_727k:
        results.append(benchmark("repeated-hostname-1000", _hostname_stress(1_000), args.iterations))
    results.append(benchmark("prior-727KiB-hostname-synthetic", _prior_727k_hostname_workload(), args.iterations))
    if args.config:
        results.append(benchmark(args.config.name, args.config.read_text(encoding="utf-8", errors="replace"), args.iterations))
    print(json.dumps({"benchmarks": results}, indent=2))


if __name__ == "__main__":
    main()
