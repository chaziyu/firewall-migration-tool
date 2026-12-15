"""Unified end-to-end performance and memory benchmark runner (Phase 0 baseline).

Measures sanitization, parsing, extraction, relationship resolution, validation,
preview, where-used, policy lookup, and Excel export separately across vendors,
configuration sizes, native modes (auto vs off), cache states (cold vs warm),
and concurrent user sessions (1, 2, 4).

Examples:
  python -m scripts.benchmarks.benchmark_e2e --vendor fortigate --size small --native-mode both
  python -m scripts.benchmarks.benchmark_e2e --vendor all --size small,medium --concurrency 1,2,4 --json-out baseline.json
"""

from __future__ import annotations

import argparse
import cProfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gc
import io
import json
import os
from pathlib import Path
import platform
import pstats
import statistics
import subprocess
import sys
from time import perf_counter, process_time
from typing import Any
import tracemalloc

ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = ROOT / "src"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

import psutil

from scripts.benchmarks.benchmark_excel_exports import (
    make_checkpoint_source,
    make_cisco_asa_source,
    make_cisco_ftd_source,
    make_palo_alto_source,
    peak_rss_bytes,
)
from scripts.benchmarks.benchmark_fortigate_fast_excel import make_source as make_fortigate_source
from scripts.build.build_native_exts import _compiler_identity

VENDORS = ("fortigate", "palo_alto", "cisco_asa", "juniper_srx", "checkpoint", "cisco_ftd")
SIZE_SCALES = {"small": 1, "medium": 3, "large": 6}
REPO_FIXTURES = {
    "fortigate": ROOT / "tests/fixtures/example_fortigate.conf",
    "palo_alto": ROOT / "tests/fixtures/palo_alto/integrated_panorama.xml",
    "juniper_srx": ROOT / "tests/fixtures/juniper_srx/coverage_smoke.set",
}


def _git_metadata() -> dict[str, str | None]:
    def _run(args: list[str]) -> str | None:
        proc = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=False)
        return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else None

    return {
        "commit_sha": _run(["git", "rev-parse", "HEAD"]),
        "branch": _run(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
    }


def _environment_metadata() -> dict[str, Any]:
    mem = psutil.virtual_memory()
    return {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        **_git_metadata(),
        "os": platform.system(),
        "os_release": platform.release(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count_logical": psutil.cpu_count(logical=True),
        "cpu_count_physical": psutil.cpu_count(logical=False),
        "total_ram_bytes": mem.total,
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "compiler_version": _compiler_identity(),
    }


def _make_juniper_source(scale: int) -> str:
    count = 1000 * scale
    lines = ["set system host-name benchmark-srx"]
    for i in range(count):
        lines.append(
            f"set security address-book global address bench-host-{i} 10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}/32"
        )
    for i in range(0, count, 10):
        lines.append(f"set security address-book global address-set bench-grp-{i // 10} address bench-host-{i}")
    for i in range(count):
        lines.extend((
            f"set security policies from-zone trust to-zone untrust policy bench-pol-{i} match source-address bench-host-{i}",
            f"set security policies from-zone trust to-zone untrust policy bench-pol-{i} match destination-address any",
            f"set security policies from-zone trust to-zone untrust policy bench-pol-{i} match application any",
            f"set security policies from-zone trust to-zone untrust policy bench-pol-{i} then permit",
        ))
    return "\n".join(lines)


def build_source(vendor: str, size: str) -> tuple[str, str]:
    if size == "fixture":
        fixture = REPO_FIXTURES.get(vendor)
        if fixture is None or not fixture.is_file():
            raise ValueError(f"No repo fixture configured for {vendor}")
        return fixture.read_text(encoding="utf-8"), f"fixture:{fixture.name}"
    scale = SIZE_SCALES[size]
    if vendor == "fortigate":
        return make_fortigate_source(1000 * scale, 500 * scale, 500 * scale, 2000 * scale), f"synthetic:scale={scale}"
    if vendor == "palo_alto":
        return make_palo_alto_source(scale), f"synthetic:scale={scale}"
    if vendor == "cisco_asa":
        return make_cisco_asa_source(scale), f"synthetic:scale={scale}"
    if vendor == "cisco_ftd":
        return make_cisco_ftd_source(scale), f"synthetic:scale={scale}"
    if vendor == "juniper_srx":
        return _make_juniper_source(scale), f"synthetic:scale={scale}"
    if vendor == "checkpoint":
        return make_checkpoint_source(scale), f"synthetic:scale={scale}"
    raise ValueError(f"Unsupported vendor: {vendor}")


def _summarize(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    ordered = sorted(values)
    p95_idx = min(len(ordered) - 1, max(0, int(round(0.95 * (len(ordered) - 1)))))
    return {
        "count": len(values),
        "min": min(values),
        "median": statistics.median(values),
        "mean": statistics.fmean(values),
        "p95": ordered[p95_idx],
        "max": max(values),
    }


def _where_used_queries(vendor: str, size: str) -> list[str]:
    if vendor not in {"fortigate", "palo_alto", "cisco_asa", "juniper_srx"}:
        return []
    if size == "fixture":
        return ["10.0.0.1"]
    if vendor in {"fortigate", "palo_alto", "juniper_srx"}:
        return ["bench-host-0" if vendor == "juniper_srx" else ("bench-address-0" if vendor == "palo_alto" else "addr_0"), "10.0.0.1"]
    return ["bench-host-0", "192.0.2.1"]


def _policy_lookup_params(vendor: str) -> dict[str, Any] | None:
    if vendor == "fortigate":
        return {"src_iface": "any", "dst_iface": "any", "src_addr": "10.0.0.1", "dst_addr": "10.0.1.1", "protocol": "tcp"}
    if vendor == "palo_alto":
        return {"policy_type": "security", "src_zone": "any", "dst_zone": "any", "src_addr": "10.0.0.1", "dst_addr": "10.0.1.1", "dst_port": "443", "protocol": "tcp"}
    if vendor == "cisco_asa":
        return {"src_iface": "any", "dst_iface": "any", "src_addr": "192.0.2.1", "dst_addr": "192.0.2.2", "dst_port": "443", "protocol": "tcp"}
    return None


def _profile_hotspots(fn, limit: int = 15) -> list[dict[str, Any]]:
    prof = cProfile.Profile()
    prof.enable()
    try:
        fn()
    finally:
        prof.disable()
    stats = pstats.Stats(prof)
    entries = []
    for func_key, (cc, nc, tt, ct, _callers) in stats.stats.items():
        filename, lineno, func_name = func_key
        entries.append({
            "file": filename,
            "line": lineno,
            "function": func_name,
            "ncalls": nc,
            "primitive_calls": cc,
            "tottime_s": tt,
            "cumtime_s": ct,
        })
    entries.sort(key=lambda item: item["cumtime_s"], reverse=True)
    return entries[:limit]


def _run_worker(args: argparse.Namespace) -> dict[str, Any]:
    from fwmigrate.application.contracts import AnalysisResult
    from fwmigrate.application.dependencies import build_application_dependencies
    from fwmigrate.application.simulators import SimulatorsService
    from fwmigrate.application.source.analysis import SourceAnalysisService
    from fwmigrate.collection.snapshot import sanitize_source
    from fwmigrate.infrastructure.cache.analysis_cache import _estimate_size_with_stats
    from fwmigrate.infrastructure.cache.settings import (
        DEFAULT_LOCAL_CACHE_MAX_BYTES,
        DEFAULT_LOCAL_CACHE_MAX_ESTIMATE_OBJECTS,
    )
    from fwmigrate.native_runtime import native_status
    from fwmigrate.source_reporting import SourceReportMetrics, source_reporters
    from fwmigrate.source_reporting.builtin import register_builtin_source_reporters

    try:
        import orjson as _orjson
    except ImportError:
        _orjson = None

    register_builtin_source_reporters()
    deps = build_application_dependencies(source_reporters=source_reporters)
    analysis_svc = SourceAnalysisService(deps)
    sim_svc = SimulatorsService(deps)
    reporter = source_reporters.get(args.vendor)
    source, source_label = build_source(args.vendor, args.size)
    proc = psutil.Process()

    def single_pipeline_pass() -> dict[str, Any]:
        metrics = SourceReportMetrics()
        t0 = perf_counter()
        c0 = process_time()

        s0 = perf_counter()
        safe = sanitize_source(args.vendor, source)
        s1 = perf_counter()

        a0 = perf_counter()
        analysis = reporter.analyze_source(safe, metrics=metrics)
        a1 = perf_counter()

        entry = AnalysisResult(source_vendor=args.vendor, source_digest="bench", analysis=analysis)

        p0 = perf_counter()
        preview = reporter.build_preview(analysis)
        p1 = perf_counter()

        _est_bytes, _est_reason, _est_visited, est_ms = _estimate_size_with_stats(
            analysis,
            DEFAULT_LOCAL_CACHE_MAX_BYTES,
            max_objects=DEFAULT_LOCAL_CACHE_MAX_ESTIMATE_OBJECTS,
        )

        ser0 = perf_counter()
        if _orjson is not None:
            _orjson.dumps(preview)
        else:
            json.dumps(preview)
        ser1 = perf_counter()

        wu_queries = _where_used_queries(args.vendor, args.size)
        wu_times: list[float] = []
        for q in wu_queries:
            w0 = perf_counter()
            analysis_svc.search_where_used(entry, q)
            wu_times.append(perf_counter() - w0)

        pl_params = _policy_lookup_params(args.vendor)
        pl_time: float | None = None
        if pl_params is not None:
            l0 = perf_counter()
            sim_svc.policy_lookup(entry, pl_params)
            pl_time = perf_counter() - l0

        e0 = perf_counter()
        with io.BytesIO() as out:
            reporter.export_excel(analysis, out, profile="full")
            export_bytes = out.tell()
        e1 = perf_counter()

        stages_ms = {
            item["stage"]: item["duration_ms"]
            for item in metrics.as_dict().get("stages", [])
        }
        return {
            "total_wall_s": perf_counter() - t0,
            "total_cpu_s": process_time() - c0,
            "sanitization_s": s1 - s0,
            "analyze_source_s": a1 - a0,
            "analyze_stages_ms": stages_ms,
            "cache_estimation_ms": est_ms,
            "preview_s": p1 - p0,
            "serialization_s": ser1 - ser0,
            "where_used_total_s": sum(wu_times) if wu_queries else None,
            "where_used_queries": len(wu_queries),
            "policy_lookup_s": pl_time,
            "export_s": e1 - e0,
            "export_bytes": export_bytes,
        }

    for _ in range(args.warmup):
        single_pipeline_pass()

    gc.collect()
    rss_before = proc.memory_info().rss
    iterations = [single_pipeline_pass() for _ in range(args.repeat)]
    rss_after = proc.memory_info().rss

    # Dedicated memory pass (tracemalloc + RSS delta)
    gc.collect()
    mem_rss_before = proc.memory_info().rss
    tracemalloc.start()
    single_pipeline_pass()
    tm_current, tm_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    mem_rss_after = proc.memory_info().rss

    # Concurrent HTTP / cache pass if requested
    concurrency_levels = [int(x) for x in args.concurrency.split(",") if x.strip()]
    http_results: dict[str, Any] = {}
    if concurrency_levels:
        from fwmigrate.web import create_app

        app = create_app({
            "TESTING": True,
            "API_RATE_LIMIT_PER_MINUTE": 100000,
            "MAX_CONCURRENT_REQUESTS": max(4, max(concurrency_levels)),
        })
        source_bytes = source.encode("utf-8")
        cache_states = ["cold", "warm"] if args.cache_state == "both" else [args.cache_state]
        for cache_state in cache_states:
            for n_users in concurrency_levels:
                if cache_state == "warm":
                    warm_resp = app.test_client().post(
                        "/api/preview",
                        data={
                            "source_vendor": args.vendor,
                            "file": (io.BytesIO(source_bytes), f"bench_{args.vendor}.txt"),
                        },
                        content_type="multipart/form-data",
                    )
                    if warm_resp.status_code != 200:
                        raise RuntimeError(f"HTTP /api/preview warmup failed with {warm_resp.status_code}")

                def _http_call(user_idx: int) -> float:
                    client = app.test_client()
                    t_req = perf_counter()
                    resp = client.post(
                        "/api/preview",
                        data={
                            "source_vendor": args.vendor,
                            "file": (io.BytesIO(source_bytes), f"bench_{args.vendor}.txt"),
                        },
                        content_type="multipart/form-data",
                        headers={"X-Session-ID": f"bench-session-{user_idx}"},
                    )
                    elapsed = perf_counter() - t_req
                    if resp.status_code != 200:
                        raise RuntimeError(f"HTTP /api/preview failed with {resp.status_code}")
                    return elapsed

                latencies: list[float] = []
                wall_start = perf_counter()
                for _ in range(args.repeat):
                    if cache_state == "cold":
                        for ext_name in ("analysis_cache", "sealed_source_store"):
                            ext = app.extensions.get(ext_name)
                            if ext is not None:
                                ext.clear()
                    with ThreadPoolExecutor(max_workers=n_users) as pool:
                        latencies.extend(pool.map(_http_call, range(n_users)))
                http_results[f"{cache_state}_c{n_users}"] = {
                    "cache_state": cache_state,
                    "concurrency": n_users,
                    "wall_total_s": perf_counter() - wall_start,
                    "latency_s": _summarize(latencies),
                }

    hotspots = _profile_hotspots(single_pipeline_pass) if args.profile_hotspots else None

    stage_keys = sorted({k for it in iterations for k in it["analyze_stages_ms"]})
    stage_summary = {
        k: _summarize([it["analyze_stages_ms"][k] for it in iterations if k in it["analyze_stages_ms"]])
        for k in stage_keys
    }

    return {
        "vendor": args.vendor,
        "size": args.size,
        "source_label": source_label,
        "source_bytes": len(source.encode("utf-8")),
        "native_mode": os.environ.get("FWMIGRATE_NATIVE_MODE", "auto"),
        "native_status": native_status(),
        "pipeline": {
            "total_wall_s": _summarize([it["total_wall_s"] for it in iterations]),
            "total_cpu_s": _summarize([it["total_cpu_s"] for it in iterations]),
            "sanitization_s": _summarize([it["sanitization_s"] for it in iterations]),
            "analyze_source_s": _summarize([it["analyze_source_s"] for it in iterations]),
            "analyze_stages_ms": stage_summary,
            "cache_estimation_ms": _summarize([it["cache_estimation_ms"] for it in iterations]),
            "preview_s": _summarize([it["preview_s"] for it in iterations]),
            "serialization_s": _summarize([it["serialization_s"] for it in iterations]),
            "where_used_total_s": _summarize([it["where_used_total_s"] for it in iterations if it["where_used_total_s"] is not None]),
            "policy_lookup_s": _summarize([it["policy_lookup_s"] for it in iterations if it["policy_lookup_s"] is not None]),
            "export_s": _summarize([it["export_s"] for it in iterations]),
        },
        "memory": {
            "rss_before_bytes": rss_before,
            "rss_after_bytes": rss_after,
            "peak_rss_bytes": peak_rss_bytes(),
            "tracemalloc_current_bytes": tm_current,
            "tracemalloc_peak_bytes": tm_peak,
            "mem_pass_rss_delta_bytes": mem_rss_after - mem_rss_before,
            "native_rss_estimate_bytes": max(0, (mem_rss_after - mem_rss_before) - tm_current),
        },
        "http_concurrency": http_results,
        "hotspots": hotspots,
    }


def _spawn_worker(
    vendor: str,
    size: str,
    native_mode: str,
    args: argparse.Namespace,
) -> dict[str, Any]:
    env = dict(os.environ)
    env["FWMIGRATE_NATIVE_MODE"] = native_mode
    cmd = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker",
        "--vendor", vendor,
        "--size", size,
        "--warmup", str(args.warmup),
        "--repeat", str(args.repeat),
        "--cache-state", args.cache_state,
        "--concurrency", args.concurrency,
    ]
    if args.profile_hotspots:
        cmd.append("--profile-hotspots")
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Worker failed for vendor={vendor} size={size} native={native_mode}:\n{proc.stderr.strip() or proc.stdout.strip()}"
        )
    return json.loads(proc.stdout)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--vendor", default="fortigate", help="Vendor name or 'all'.")
    parser.add_argument("--size", default="small", help="Comma-separated sizes (small,medium,large,fixture) or 'all'.")
    parser.add_argument("--native-mode", choices=("auto", "off", "required", "both"), default="both")
    parser.add_argument("--cache-state", choices=("cold", "warm", "both"), default="both")
    parser.add_argument("--concurrency", default="1,2,4", help="Comma-separated HTTP concurrency levels.")
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--profile-hotspots", action="store_true")
    parser.add_argument("--quick", action="store_true", help="Fast smoke preset (warmup=0, repeat=1, concurrency=1).")
    parser.add_argument("--json-out", type=Path, help="Optional JSON output file path.")
    args = parser.parse_args(argv)

    if args.quick:
        args.warmup = 0
        args.repeat = 1
        args.concurrency = "1"
        args.cache_state = "cold"

    if args.worker:
        print(json.dumps(_run_worker(args)))
        return 0

    vendors = list(VENDORS) if args.vendor == "all" else [v.strip() for v in args.vendor.split(",") if v.strip()]
    sizes = (
        ["small", "medium", "large", "fixture"]
        if args.size == "all"
        else [s.strip() for s in args.size.split(",") if s.strip()]
    )
    native_modes = ["auto", "off"] if args.native_mode == "both" else [args.native_mode]

    cases = []
    for vendor in vendors:
        for size in sizes:
            if size == "fixture" and vendor not in REPO_FIXTURES:
                continue
            for mode in native_modes:
                cases.append(_spawn_worker(vendor, size, mode, args))

    report = {
        "metadata": _environment_metadata(),
        "cases": cases,
    }
    encoded = json.dumps(report, indent=2)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
