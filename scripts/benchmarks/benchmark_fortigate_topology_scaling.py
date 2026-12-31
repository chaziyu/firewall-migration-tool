"""Compare FortiGate report/topology costs at increasing managed-switch sizes.

Runs sanitized deterministic synthetic configurations in fresh child processes.
The candidate and baseline use the same interpreter, environment, source text,
warmups and measured repetitions, reporting actual native runtime status.

Example:
  python -m scripts.benchmarks.benchmark_fortigate_topology_scaling --compare-root C:/repo-main
"""

from __future__ import annotations

import argparse
import ctypes
import importlib.util
import io
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
from time import perf_counter
from typing import Any


def make_source(switch_count: int) -> str:
    """Build a stable FortiOS 7.2-shaped multi-VDOM topology workload."""
    vdom_count = 4
    physical_ports = 8
    vlans_per_vdom = 8
    lines = ["#config-version=FG6H0E-7.2.9-FW-build1688-240813", "config system interface"]
    for vdom_index in range(vdom_count):
        vdom = f"tenant{vdom_index}"
        for port_index in (1, 2):
            lines.extend((
                f'    edit "fl{vdom_index}-port{port_index}"',
                f'        set vdom "{vdom}"',
                "        set type physical",
                "    next",
            ))
        lines.extend((
            f'    edit "fortilink{vdom_index}"',
            f'        set vdom "{vdom}"',
            "        set type aggregate",
            f'        set member "fl{vdom_index}-port1" "fl{vdom_index}-port2"',
            "        set lacp-mode active",
            "        set fortilink enable",
            "        set fortilink-split-interface enable",
            "    next",
        ))
        for vlan_index in range(vlans_per_vdom):
            lines.extend((
                f'    edit "vlan{vdom_index}-{vlan_index}"',
                f'        set vdom "{vdom}"',
                "        set type vlan",
                f'        set interface "fortilink{vdom_index}"',
                f"        set vlanid {100 + vlan_index}",
                "    next",
            ))
    lines.append("end")
    lines.append("config switch-controller fortilink-settings")
    for vdom_index in range(vdom_count):
        lines.extend((
            f'    edit "settings{vdom_index}"',
            f'        set fortilink "fortilink{vdom_index}"',
            "    next",
        ))
    lines.extend(("end", "config switch-controller managed-switch"))
    for switch_index in range(switch_count):
        vdom_index = switch_index % vdom_count
        vdom = f"tenant{vdom_index}"
        switch_id = f"BENCH-SW-{switch_index:04d}"
        switch_name = f"bench-switch-{switch_index:04d}"
        vdom_peer_rank = (switch_index // vdom_count) ^ 1
        peer_index = vdom_index + vdom_peer_rank * vdom_count
        peer_exists = peer_index < switch_count
        mclag_name = f"server-mclag-v{vdom_index}-{(switch_index // vdom_count) // 2:03d}"
        peer_name = f"bench-switch-{peer_index:04d}"
        peer_serial = f"BENCH-SERIAL-{peer_index:04d}"
        lines.extend((
            f'    edit "{switch_id}"',
            f'        set owner-vdom "{vdom}"',
            f'        set name "{switch_name}"',
            f'        set sn "BENCH-SERIAL-{switch_index:04d}"',
            "        config ports",
        ))
        for port_index in range(1, physical_ports + 1):
            vlan_index = (switch_index + port_index) % vlans_per_vdom
            allowed_index = (vlan_index + 1) % vlans_per_vdom
            lines.extend((
                f'            edit "port{port_index}"',
                "                set type physical",
                f'                set vlan "vlan{vdom_index}-{vlan_index}"',
                f'                set allowed-vlans "vlan{vdom_index}-{vlan_index}" "vlan{vdom_index}-{allowed_index}"',
                f'                set untagged-vlans "vlan{vdom_index}-{vlan_index}"',
            ))
            if port_index == 1:
                lines.append("                set fortilink-port 1")
                if peer_exists:
                    lines.extend((
                        f'                set isl-peer-device-name "{peer_name}"',
                        f'                set isl-peer-device-sn "{peer_serial}"',
                        '                set isl-peer-port-name "port1"',
                    ))
            if port_index in (5, 6):
                lines.append(f'                set trunk "{mclag_name}"')
            elif port_index in (7, 8):
                lines.append('                set trunk "uplink-lag"')
            lines.append("            next")
        lines.extend((
            '            edit "uplink-lag"',
            "                set type trunk",
            '                set members "port7" "port8"',
            '                set vlan "vlan' + f"{vdom_index}-{switch_index % vlans_per_vdom}" + '"',
            "            next",
            f'            edit "{mclag_name}"',
            "                set type trunk",
            '                set members "port5" "port6"',
            "                set mclag enable",
            '                set vlan "vlan' + f"{vdom_index}-{(switch_index + 1) % vlans_per_vdom}" + '"',
            "            next",
            "        end",
            "    next",
        ))
    lines.append("end")
    return "\n".join(lines) + "\n"


def _peak_rss_bytes() -> int | None:
    if os.name != "nt":
        try:
            import resource
            peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            return peak if sys.platform == "darwin" else peak * 1024
        except ImportError:
            return None

    class ProcessMemoryCounters(ctypes.Structure):
        _fields_ = [
            ("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    counters = ProcessMemoryCounters()
    counters.cb = ctypes.sizeof(counters)
    from ctypes import wintypes
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    psapi.GetProcessMemoryInfo.argtypes = (wintypes.HANDLE, ctypes.POINTER(ProcessMemoryCounters), wintypes.DWORD)
    psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
    if psapi.GetProcessMemoryInfo(kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        return counters.PeakWorkingSetSize
    return None


def _stats(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    return {
        "median": statistics.median(ordered),
        "p95": ordered[math.ceil(len(ordered) * 0.95) - 1],
    }


def _worker(args: argparse.Namespace) -> dict[str, Any]:
    root = args.root.resolve()
    sys.path.insert(0, str(root / "src"))
    from fwmigrate.source_reporting import ExcelExportProfile, SourceReportMetrics
    from fwmigrate.vendors.fortigate.relationships.references import build_reference_index
    from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter

    build_managed_switch_topology = None
    if importlib.util.find_spec("fwmigrate.vendors.fortigate.relationships.topology.managed_switches"):
        from fwmigrate.vendors.fortigate.relationships.topology.managed_switches import build_managed_switch_topology

    source = make_source(args.switch_count)
    reporter = FortiGateSourceReporter()
    metrics: dict[str, list[float]] = {
        "parse": [], "extraction": [], "reference_index": [], "managed_switch_resolution": [],
        "derived_views": [], "validation": [], "web_preview": [], "web_preview_serialization": [],
        "fast_excel": [], "full_excel": [], "end_to_end": [],
    }
    output_sizes = {"web_preview": [], "fast_excel": [], "full_excel": []}
    counts: dict[str, int] = {}
    from fwmigrate.native_runtime import native_status
    native_runtime = native_status()
    for iteration in range(args.warmup + args.repeat):
        report_metrics = SourceReportMetrics()
        started = perf_counter()
        analysis = reporter.analyze_source(source, metrics=report_metrics)
        analyzed = perf_counter()
        preview = reporter.build_preview(analysis)
        preview_finished = perf_counter()
        serialized_preview = json.dumps(preview, ensure_ascii=False, separators=(",", ":"), default=str).encode("utf-8")
        preview_serialized = perf_counter()
        output_sizes["web_preview"].append(len(serialized_preview))
        if iteration >= args.warmup:
            metrics["web_preview_serialization"].append(preview_serialized - preview_finished)
        previewed = perf_counter()
        for profile, name in ((ExcelExportProfile.FAST, "fast_excel"), (ExcelExportProfile.FULL, "full_excel")):
            with io.BytesIO() as output:
                reporter.export_excel(analysis, output, profile=profile)
                output_sizes[name].append(output.tell())
            if iteration >= args.warmup:
                metrics[name].append(perf_counter() - previewed)
            previewed = perf_counter()
        finished = perf_counter()
        if iteration >= args.warmup:
            stage_times = {item.stage: item.duration_ms / 1000 for item in report_metrics.stages}
            for stage, target in (("fortigate_parse", "parse"), ("fortigate_extraction", "extraction"),
                                  ("fortigate_derived_views", "derived_views"),
                                  ("fortigate_validation", "validation")):
                metrics[target].append(stage_times.get(stage, 0.0))
            metrics["web_preview"].append(preview_finished - analyzed)
            metrics["end_to_end"].append(finished - started)
            reference_started = perf_counter()
            references = build_reference_index(
                analysis.extracted.config, source_identities=analysis.extracted.model_identity_index,
            )
            reference_finished = perf_counter()
            metrics["reference_index"].append(reference_finished - reference_started)
            managed = None
            if build_managed_switch_topology is not None:
                managed_started = perf_counter()
                managed = build_managed_switch_topology(
                    analysis.extracted.config, references, topology_context=analysis.derived.topology_context,
                )
                metrics["managed_switch_resolution"].append(perf_counter() - managed_started)
            counts = {
                "interfaces": len(analysis.extracted.config.network.interfaces),
                "managed_switches": len(analysis.extracted.config.switching.managed_switches),
                "managed_switch_ports": len(analysis.extracted.config.switching.managed_switches) and sum(
                    len(switch.ports) for switch in analysis.extracted.config.switching.managed_switches
                ) or 0,
                "managed_relationship_edges": len(managed.edges) if managed is not None else 0,
                "managed_findings": len(managed.findings) if managed is not None else 0,
                "validation_findings": len(analysis.validation.issues),
            }

    return {
        "switch_count_requested": args.switch_count,
        "configuration_bytes": len(source.encode("utf-8")),
        "warmups": args.warmup,
        "measured_runs": args.repeat,
        "native_runtime": native_runtime,
        "times_seconds": {name: _stats(values) if values else None for name, values in metrics.items()},
        "output_payload_bytes": {
            name: _stats([float(value) for value in values]) for name, values in output_sizes.items()
        },
        "peak_process_rss_bytes": _peak_rss_bytes(),
        "counts": counts,
    }


def _run_worker(script: Path, root: Path, switch_count: int, warmup: int, repeat: int) -> dict[str, Any]:
    command = [sys.executable, str(script), "--worker", "--root", str(root), "--switch-count", str(switch_count),
               "--warmup", str(warmup), "--repeat", str(repeat)]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(f"Benchmark worker failed for {root} with {switch_count} switches: {result.stderr[-2000:]}")
    return json.loads(result.stdout)


def _comparison(baseline: dict[str, Any], candidate: dict[str, Any]) -> dict[str, Any]:
    time_deltas: dict[str, Any] = {}
    for metric, baseline_result in baseline["times_seconds"].items():
        candidate_result = candidate["times_seconds"].get(metric)
        if baseline_result is None or candidate_result is None:
            continue
        before = baseline_result["median"]
        after = candidate_result["median"]
        time_deltas[metric] = {
            "absolute_delta_seconds": after - before,
            "percent_delta": None if before == 0 else (after - before) / before * 100,
        }
    payload_deltas: dict[str, Any] = {}
    for metric, before in baseline["output_payload_bytes"].items():
        after = candidate["output_payload_bytes"].get(metric)
        if before is None or after is None:
            continue
        payload_deltas[metric] = {
            "absolute_delta_bytes": after["median"] - before["median"],
            "percent_delta": None if before["median"] == 0 else
            (after["median"] - before["median"]) / before["median"] * 100,
        }
    before_rss, after_rss = baseline.get("peak_process_rss_bytes"), candidate.get("peak_process_rss_bytes")
    if before_rss is not None and after_rss is not None:
        peak_rss = {
            "absolute_delta_bytes": after_rss - before_rss,
            "percent_delta": None if before_rss == 0 else (after_rss - before_rss) / before_rss * 100,
        }
    else:
        peak_rss = None
    return {"times_seconds": time_deltas, "output_payload_bytes": payload_deltas, "peak_process_rss_bytes": peak_rss}


def _revision_label(root: Path) -> str:
    revision = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "--short", "HEAD"], text=True,
    ).strip()
    branch = subprocess.run(
        ["git", "-C", str(root), "branch", "--show-current"],
        text=True, capture_output=True, check=True,
    ).stdout.strip()
    dirty = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain"],
        text=True, capture_output=True, check=True,
    ).stdout.strip()
    label = f"{branch or 'detached'}@{revision}"
    return label + (" + working tree changes" if dirty else "")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--compare-root", type=Path, help="baseline checkout; candidate is --root")
    parser.add_argument("--switch-counts", type=int, nargs="+", default=[0, 1, 10, 25, 50, 100, 250])
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--repeat", type=int, default=5)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--switch-count", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.repeat < 3 or args.warmup < 0:
        parser.error("--repeat must be at least 3 and --warmup must be nonnegative")
    if args.worker:
        print(json.dumps(_worker(args), separators=(",", ":")))
        return
    if args.compare_root is None:
        parser.error("--compare-root is required for before/after measurement")
    cases = {}
    roots = [("baseline", args.compare_root.resolve()), ("candidate", args.root.resolve())]
    for index, switch_count in enumerate(args.switch_counts):
        current_roots = roots if index % 2 == 0 else list(reversed(roots))
        measurements = {
            label: _run_worker(Path(__file__).resolve(), root, switch_count, args.warmup, args.repeat)
            for label, root in current_roots
        }
        baseline = measurements["baseline"]
        candidate = measurements["candidate"]
        cases[str(switch_count)] = {
            "baseline": baseline,
            "candidate": candidate,
            "comparison": _comparison(baseline, candidate),
        }
        print(json.dumps({"switch_count": switch_count, **cases[str(switch_count)]}, separators=(",", ":")), flush=True)
    result = {
        "baseline_revision": _revision_label(args.compare_root.resolve()),
        "candidate_revision": _revision_label(args.root.resolve()),
        "native_runtime": {
            "baseline": next(iter(cases.values()))["baseline"]["native_runtime"] if cases else None,
            "candidate": next(iter(cases.values()))["candidate"]["native_runtime"] if cases else None,
        },
        "workload_definition": "8 physical ports and 2 trunks per managed switch; 4 VDOMs; 8 VLAN interfaces per VDOM; 3 VLAN references per port; paired explicit MCLAG trunks and configured ISL peer metadata.",
        "cases": cases,
    }
    if args.output:
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
