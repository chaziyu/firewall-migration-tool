"""Time-bounded local performance smoke benchmark (no installs or builds).

Run with the project's existing Python environment. Each case is isolated in a
child process; partial results and failures are retained in a root TXT file.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
from time import perf_counter

ROOT = Path(__file__).resolve().parents[2]
BUDGET_SECONDS = 105


def worker(vendor, size, repeat):
    sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
    import psutil
    import fwmigrate
    from fwmigrate.native_runtime import native_status
    from fwmigrate.web import create_app
    from scripts.benchmarks.benchmark_e2e import build_source
    from scripts.benchmarks.benchmark_excel_exports import peak_rss_bytes

    if not Path(fwmigrate.__file__).resolve().is_relative_to(ROOT / "src"):
        raise RuntimeError("Wrong backend import: " + str(fwmigrate.__file__))
    source, label = build_source(vendor, size)
    raw = source.encode("utf-8")
    app = create_app({"TESTING": True, "WEB_MODE": "local", "REQUIRE_WEB_AUTH": False,
                      "API_RATE_LIMIT_PER_MINUTE": 100000})
    cache = app.extensions["analysis_cache"]
    coordinator = app.extensions["source_session_coordinator"]
    process = psutil.Process()
    samples = {}
    print(json.dumps({"event": "case", "vendor": vendor, "size": size, "source_label": label,
                      "source_bytes": len(raw), "source_sha256": hashlib.sha256(raw).hexdigest(),
                      "native_status": native_status(), "backend": str(fwmigrate.__file__),
                      "cache_limits": cache.stats()}), flush=True)

    for run in range(repeat):
        coordinator.clear_all()
        client = app.test_client()

        def upload():
            return client.post("/api/preview", data={
                "source_vendor": vendor, "file": (io.BytesIO(raw), "benchmark.conf" if vendor == "fortigate" else "benchmark.xml"),
                "defer_details": "true", "collect_metrics": "true",
            })

        timings = {}
        statuses = {}

        def measure(name, fn):
            started = perf_counter()
            response = fn()
            elapsed = (perf_counter() - started) * 1000
            statuses[name] = response.status_code
            timings[name] = round(elapsed, 3)
            samples.setdefault(name, []).append(elapsed)
            if response.status_code != 200:
                raise RuntimeError(f"{name}: HTTP {response.status_code}")
            return response

        response = measure("cold_deferred_upload", upload)
        preview = response.get_json()
        first_stats = cache.stats()
        deferred = preview.get("deferred_sections", {})

        def payload(section):
            value = {"source_vendor": vendor, "source_digest": preview["source_digest"], "section": section}
            if preview.get("evidence_id"):
                value["evidence_id"] = preview["evidence_id"]
            return value

        def section(section_name):
            return client.post("/api/preview/section", json=payload(section_name))

        counts = {}
        for key in ("addresses", "policies"):
            if not deferred.get(key):
                continue
            first = measure(f"first_{key}", lambda: section(key)).get_json()["rows"]
            again = measure(f"repeat_{key}", lambda: section(key)).get_json()["rows"]
            if first != again:
                raise RuntimeError(f"Repeated section mismatch: {key}")
            counts[key] = {"declared": deferred[key], "actual": len(first)}
            del first, again
        measure("warm_deferred_upload", upload)
        after = cache.stats()
        unauthorized = app.test_client().post("/api/preview/section", json=payload("addresses")).status_code
        if unauthorized == 200:
            raise RuntimeError("Cross-session digest accepted")
        # Measure payload contributors outside the timed request. Do not log data.
        field_sizes = {key: len(app.json.dumps(value).encode("utf-8")) for key, value in preview.items()}
        section_sizes = {key: len(app.json.dumps(value).encode("utf-8"))
                         for key, value in preview.get("sections", {}).items()}
        print(json.dumps({
            "event": "sample", "vendor": vendor, "size": size, "run": run + 1,
            "timings_ms": timings, "http_status": statuses, "initial_response_bytes": len(response.data),
            "field_bytes": dict(sorted(field_sizes.items(), key=lambda x: -x[1])),
            "largest_section_bytes": dict(sorted(section_sizes.items(), key=lambda x: -x[1])[:15]),
            "deferred_counts": deferred, "section_counts": counts,
            "diagnostics": preview.get("diagnostics", {}).get("metrics"),
            "cold_cache": first_stats, "final_cache": after,
            "core_load_delta_after_cold": after["loads"] - first_stats["loads"],
            "cross_session_status": unauthorized, "rss_bytes": process.memory_info().rss,
            "peak_rss_bytes": peak_rss_bytes(),
        }, default=str), flush=True)
    print(json.dumps({"event": "summary", "vendor": vendor, "size": size,
                      "median_ms": {k: round(statistics.median(v), 3) for k, v in samples.items()},
                      "sample_counts": {k: len(v) for k, v in samples.items()}}), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", action="store_true")
    parser.add_argument("--vendor", default="fortigate")
    parser.add_argument("--size", default="small")
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    if args.worker:
        worker(args.vendor, args.size, args.repeat)
        return 0

    started = perf_counter()
    path = ROOT / f"Benchmark Results - {datetime.now().strftime('%Y%m%d-%H%M%S-%f')}.txt"
    failures = []
    completed = []
    cases = [("fortigate", "small", 2), ("palo_alto", "small", 2),
             ("fortigate", "medium", 1), ("palo_alto", "medium", 1)]
    with path.open("x", encoding="utf-8") as report:
        def log(message):
            report.write(str(message) + "\n")
            report.flush()
        print(f"Report: {path}", flush=True)
        log("FIREWALL MIGRATION TOOL - QUICK LOCAL BENCHMARK")
        log(f"Started UTC: {datetime.now(timezone.utc).isoformat()}")
        log(f"Budget: {BUDGET_SECONDS} seconds; Python: {sys.version}; OS: {platform.platform()}; CPUs: {os.cpu_count()}")
        log("Current checkout only; existing dependencies/native binaries; no builds or installs.")
        try:
            head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True,
                                  text=True, timeout=3, check=True)
            log("Commit: " + head.stdout.strip())
        except (OSError, subprocess.SubprocessError) as exc:
            log(f"Git metadata unavailable: {exc}")
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("FWMIGRATE_")}
        env.pop("PYTHONHOME", None)
        env.update({"PYTHONPATH": os.pathsep.join((str(ROOT / "src"), str(ROOT))),
                    "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8",
                    "FWMIGRATE_WEB_MODE": "local", "FWMIGRATE_NATIVE_MODE": "auto"})
        for vendor, size, repeat in cases:
            remaining = BUDGET_SECONDS - (perf_counter() - started)
            name = f"{vendor}/{size}"
            if remaining < 3:
                log(f"SKIPPED {name}: global time budget exhausted")
                continue
            print(f"Benchmarking {name}", flush=True)
            log(f"\n=== {name} ({repeat} samples) ===")
            command = [sys.executable, str(Path(__file__).resolve()), "--worker",
                       "--vendor", vendor, "--size", size, "--repeat", str(repeat)]
            try:
                result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, encoding="utf-8", errors="replace",
                                        timeout=remaining)
                log(result.stdout)
                log(f"Exit code: {result.returncode}")
                if result.returncode:
                    failures.append(name)
                else:
                    completed.append(name)
            except subprocess.TimeoutExpired as exc:
                output = exc.stdout or b""
                log(output.decode("utf-8", errors="replace") if isinstance(output, bytes) else output)
                log(f"TIMEOUT {name}: global time budget exhausted")
                failures.append(name + " (timeout)")
            except OSError as exc:
                log(f"ERROR {name}: {exc}")
                failures.append(name)
        log("\n=== FINAL STATUS ===")
        log(f"Completed: {completed}")
        log(f"Failed: {failures}")
        log(f"Elapsed seconds: {perf_counter() - started:.2f}")
        log("This is a smoke benchmark, not a full regression or statistically reliable P95 measurement.")
        log("No automatic A/B comparison, UI click-to-paint, packaged EXE or Server stress test.")
        log("Compare identical fixture hashes and native status against previous reports.")
        log("If dependencies are missing, prepare the normal project environment before retrying.")
    print(f"Report saved: {path}", flush=True)
    return 1 if failures or len(completed) != len(cases) else 0


if __name__ == "__main__":
    raise SystemExit(main())
