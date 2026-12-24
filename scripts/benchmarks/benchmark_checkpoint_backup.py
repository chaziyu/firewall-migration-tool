"""Compare the Check Point native and Python lexical kernels in fresh processes.

Only timings, counts and parity booleans are written; no configuration values,
archive names, digests or paths are included in the report.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import redirect_stdout, redirect_stderr
from functools import wraps
import hashlib
import io
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[2]


def _peak_bytes():
    try:
        if os.name == "nt":
            import ctypes as c
            from ctypes import wintypes as w

            class Counters(c.Structure):
                _fields_ = [("cb", w.DWORD), ("PageFaultCount", w.DWORD)] + [
                    (name, c.c_size_t) for name in (
                        "PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                        "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage", "QuotaNonPagedPoolUsage",
                        "PagefileUsage", "PeakPagefileUsage",
                    )
                ]

            counters = Counters()
            counters.cb = c.sizeof(counters)
            process = c.windll.kernel32.GetCurrentProcess
            process.argtypes = []
            process.restype = w.HANDLE
            memory = c.windll.psapi.GetProcessMemoryInfo
            memory.argtypes = [w.HANDLE, c.POINTER(Counters), w.DWORD]
            memory.restype = w.BOOL
            if memory(process(), c.byref(counters), counters.cb):
                return int(counters.PeakWorkingSetSize)
            return None
        import resource
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(value if sys.platform == "darwin" else value * 1024)
    except Exception:
        return None


def _worker(archive, mode, excel, profile, prepared=False):
    sys.path.insert(0, str(ROOT / "src"))
    result = {"mode": mode, "status": "failed"}
    timings = defaultdict(lambda: [0, 0.0])
    patches = []
    start = perf_counter()
    stage_name = "imports"

    def wrap(module, name, label):
        original = getattr(module, name)

        @wraps(original)
        def timed(*args, **kwargs):
            begin = perf_counter()
            try:
                return original(*args, **kwargs)
            finally:
                timings[label][0] += 1
                timings[label][1] += perf_counter() - begin
        setattr(module, name, timed)
        patches.append((module, name, original))

    def stage(name, callback):
        nonlocal stage_name
        stage_name = name
        begin = perf_counter()
        value = callback()
        result[name] = round(perf_counter() - begin, 3)
        return value

    try:
        with open(os.devnull, "w", encoding="utf-8") as quiet, redirect_stdout(quiet), redirect_stderr(quiet):
            from fwmigrate.collection.checkpoint import backup_archive, backup_mgmt, backup_native_interfaces, backup_sql
            from fwmigrate.collection.checkpoint.backup_kernels import NATIVE
            from fwmigrate.collection.checkpoint.backup_native_evidence import NativeEvidence
            from fwmigrate.collection.checkpoint.backup_native_interfaces import NativeInterfaceScanner
            from fwmigrate.collection.snapshot import make_snapshot, parse_snapshot, prepare_collected_snapshot
            from fwmigrate.vendors.checkpoint import source_report

            result["native_available"] = NATIVE is not None
            result["native_api_version"] = getattr(NATIVE, "API_VERSION", None)
            result["native_batch_available"] = callable(getattr(NATIVE, "compact_copy_rows", None))
            result["native_rule_scan_available"] = callable(getattr(NATIVE, "scan_rule_lines", None))
            result["native_interface_scan_available"] = callable(getattr(NATIVE, "scan_interface_boundaries", None))
            result["native_interface_prefilter_available"] = callable(getattr(NATIVE, "scan_interface_candidates", None))
            if (mode == "native") != (NATIVE is not None):
                raise RuntimeError("Requested Check Point kernel mode is unavailable.")
            if mode == "native" and not (
                result["native_api_version"] == 3 and result["native_batch_available"]
                and result["native_rule_scan_available"] and result["native_interface_scan_available"]
                and result["native_interface_prefilter_available"]
            ):
                raise RuntimeError("Rebuild the Check Point native extension for the refined API v3.")
            for module, name, label in (
                (backup_sql, "_scan", "copy_scan"),
                (backup_sql, "_select_revisions", "revision_selection"),
                (backup_sql, "build_management_responses", "management_reconstruction"),
                (backup_mgmt, "parse_fwset", "fwset_parse"),
                (NativeEvidence, "add", "native_scan"),
                (NativeInterfaceScanner, "consume_bytes", "native_interface_scan"),
                (backup_native_interfaces, "parse_fwset", "native_interface_fwset_parse"),
            ):
                wrap(module, name, label)
            if mode == "native":
                wrap(NATIVE, "scan_interface_candidates", "native_interface_boundary_prefilter")
            if profile:
                # Per-record/per-field timers perturb throughput; enable only for diagnosis.
                wrap(NativeInterfaceScanner, "_finish_record", "native_interface_finish_record")
                wrap(backup_sql, "_copy_text", "copy_text")
                wrap(backup_sql, "_compact", "compact")
            with archive.open("rb") as stream:
                collected = stage("archive_read_seconds", lambda: backup_archive.read_checkpoint_backup(stream))
            # Hashes remain in the parent process for equality checks only.
            canonical = json.dumps(json.loads(collected.source_text), sort_keys=True, separators=(",", ":"))
            result["_source_digest"] = hashlib.sha256(canonical.encode()).hexdigest()
            del canonical
            if prepared:
                snapshot, restored = stage("prepared_snapshot_seconds", lambda collected=collected: prepare_collected_snapshot(collected))
            else:
                snapshot = stage("snapshot_create_seconds", lambda collected=collected: make_snapshot(collected))
                data = stage("snapshot_json_seconds", lambda snapshot=snapshot: json.dumps(snapshot).encode())
                restored = stage("snapshot_validation_seconds", lambda: parse_snapshot(data))
                del data
            del collected, snapshot
            reporter = source_report.CheckPointSourceReporter()
            analysis = stage("analysis_seconds", lambda: reporter.analyze_source(restored.source_text))
            stage("deferred_preview_seconds", lambda: reporter.build_preview(analysis, defer_details=True))
            result["model_counts"] = {
                name: len(getattr(analysis.config, name))
                for name in type(analysis.config).model_fields
                if isinstance(getattr(analysis.config, name), list)
            }
            result["source_inventory_count"] = len(analysis.source_inventory)
            if excel:
                with io.BytesIO() as output:
                    stage("full_excel_seconds", lambda: reporter.export_excel(analysis, output))
                    result["excel_bytes"] = output.tell()
            result["status"] = "completed"
    except Exception as exc:
        result.update(error_type=type(exc).__name__, failed_stage=stage_name)
    finally:
        for module, name, original in reversed(patches):
            setattr(module, name, original)
    result["total_seconds"] = round(perf_counter() - start, 3)
    result["process_peak_working_set_bytes"] = _peak_bytes()
    result["inclusive_function_timings"] = {
        name: {"calls": count, "seconds": round(seconds, 3)}
        for name, (count, seconds) in timings.items()
    }
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--excel", action="store_true")
    parser.add_argument("--profile", action="store_true", help="Measure Python per-field COPY overhead (slower; native batch fields are not individually timed).")
    parser.add_argument("--prepared", action="store_true", help="Measure the new server-collected snapshot path rather than portable snapshot roundtrip.")
    parser.add_argument("--worker", choices=("python", "native"), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.worker:
        result = _worker(args.archive, args.worker, args.excel, args.profile, args.prepared)
        print(json.dumps(result))
        return 0 if result["status"] == "completed" else 1
    if not args.output or not 1 <= args.repeat <= 10 or not args.archive.is_file():
        parser.error("Provide an existing archive, output path and 1–10 repetitions.")
    samples = []
    digests = []
    for repeat in range(args.repeat):
        # Alternate order to reduce warm-cache bias.
        for mode in (("python", "native") if repeat % 2 == 0 else ("native", "python")):
            print(f"Run {repeat + 1}/{args.repeat}: {mode}", flush=True)
            env = dict(os.environ, FWMIGRATE_NATIVE_MODE="auto", PYTHONHASHSEED="0",
                       FWMIGRATE_NATIVE_CHECKPOINT_BACKUP="1" if mode == "native" else "0")
            command = [sys.executable, str(Path(__file__).resolve()), "--archive", str(args.archive),
                       "--worker", mode]
            if args.excel:
                command.append("--excel")
            if args.profile:
                command.append("--profile")
            if args.prepared:
                command.append("--prepared")
            process = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True, check=False)
            try:
                sample = json.loads(process.stdout)
            except (ValueError, TypeError):
                sample = {"mode": mode, "status": "failed", "error_type": "WorkerProcessError"}
            digests.append(sample.pop("_source_digest", None))
            samples.append(sample)
    completed = all(sample.get("status") == "completed" for sample in samples)
    parity = completed and None not in digests and len(set(digests)) == 1
    medians = {}
    for mode in ("python", "native"):
        group = [sample for sample in samples if sample["mode"] == mode and sample["status"] == "completed"]
        medians[mode] = {
            field: round(statistics.median(sample[field] for sample in group), 3)
            for field in ("total_seconds", "archive_read_seconds", "analysis_seconds", "full_excel_seconds",
                          "prepared_snapshot_seconds", "process_peak_working_set_bytes")
            if group and all(isinstance(sample.get(field), (int, float)) for sample in group)
        }
    report = {"format": "checkpoint-native-ab-v1", "repeat": args.repeat, "profile": args.profile,
              "prepared_snapshot": args.prepared,
              "all_completed": completed, "source_bundle_identical": parity,
              "medians": medians, "samples": samples,
              "note": "Isolated parser runs; excludes upload transport and session cache. Function timings overlap."}
    args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return 0 if parity else 1


if __name__ == "__main__":
    raise SystemExit(main())
