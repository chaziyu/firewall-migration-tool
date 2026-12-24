"""Measure actual deferred preview/API cache lifecycle with synthetic inputs.

Internal worker for Run Performance Benchmark.bat. No configuration payloads
are written to the report. Timings exclude Flask app/client construction and
JSON decoding by the test harness, but include server serialization.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import statistics
import sys
from time import perf_counter

# Always import the checkout being tested, not the runner's own checkout.
ROOT = Path.cwd().resolve()
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

import fwmigrate
from fwmigrate.native_runtime import native_status
from fwmigrate.web import create_app
from scripts.benchmarks.benchmark_e2e import build_source
from scripts.benchmarks.benchmark_excel_exports import peak_rss_bytes


def summarize(samples):
    ordered = sorted(samples)
    return {
        "n": len(samples),
        "median_ms": round(statistics.median(samples), 3),
        "p95_ms": round(ordered[min(len(ordered) - 1, max(0, (95 * len(ordered) + 99) // 100 - 1))], 3),
        "min_ms": round(ordered[0], 3),
        "max_ms": round(ordered[-1], 3),
        "samples_ms": [round(value, 3) for value in samples],
    }


def make_app(mode="local"):
    return create_app({"TESTING": True, "WEB_MODE": mode,
                       "REQUIRE_WEB_AUTH": False, "API_RATE_LIMIT_PER_MINUTE": 100000})


def timed(call):
    started = perf_counter()
    response = call()
    elapsed = (perf_counter() - started) * 1000
    return response, elapsed


def upload(client, vendor, source, *, defer=True):
    return client.post("/api/preview", data={
        "source_vendor": vendor,
        "file": (io.BytesIO(source.encode("utf-8")), "benchmark.conf" if vendor == "fortigate" else "benchmark.xml"),
        "defer_details": "true" if defer else "false",
        "collect_metrics": "true",
    })


def require_ok(response, label):
    if response.status_code != 200:
        # Do not dump response bodies: they can contain source data.
        raise RuntimeError(f"{label}: HTTP {response.status_code}")
    return response.get_json()


def payload_for(preview, vendor, section):
    payload = {"source_vendor": vendor, "source_digest": preview["source_digest"], "section": section}
    if preview.get("evidence_id"):
        payload["evidence_id"] = preview["evidence_id"]
    return payload


def section_call(client, preview, vendor, section, *, prefetch=False):
    payload = payload_for(preview, vendor, section)
    if prefetch:
        payload["prefetch"] = True
    return client.post("/api/preview/section", json=payload)


def fingerprint(rows):
    return hashlib.sha256(json.dumps(rows, sort_keys=True, ensure_ascii=False,
                                    separators=(",", ":")).encode("utf-8")).hexdigest()


def lifecycle(vendor, size, repeat, warmup, legacy):
    source, label = build_source(vendor, size)
    app = make_app()
    cache = app.extensions["analysis_cache"]
    coordinator = app.extensions["source_session_coordinator"]
    samples = {}
    observations = []
    for i in range(warmup + repeat):
        coordinator.clear_all()
        client = app.test_client()
        timings = {}

        def measure(name, call):
            response, ms = timed(call)
            timings[name] = ms
            return response

        response = measure("cold_deferred_upload", lambda: upload(client, vendor, source))
        preview = require_ok(response, "cold deferred upload")
        initial_stats = cache.stats()
        initial_bytes = len(response.data)
        initial_metrics = preview.get("diagnostics", {}).get("metrics")
        deferred = preview.get("deferred_sections", {})
        for section in ("addresses", "policies", "source_inventory"):
            if not deferred.get(section):
                continue
            first = require_ok(measure(f"first_{section}", lambda: section_call(client, preview, vendor, section)), section)
            again = require_ok(measure(f"repeat_{section}", lambda: section_call(client, preview, vendor, section)), section)
            if first["rows"] != again["rows"]:
                raise RuntimeError(f"Repeated section changed: {section}")
        after_sections = cache.stats()
        warm_response = measure("warm_deferred_upload", lambda: upload(client, vendor, source))
        require_ok(warm_response, "warm deferred upload")
        after_warm = cache.stats()

        # The historical baseline did not implement cache-only prefetch.
        prefetch = None
        if not legacy and deferred.get("addresses"):
            before = cache.stats()["loads"]
            result = measure("prefetch_resident", lambda: section_call(client, preview, vendor, "addresses", prefetch=True))
            prefetch = {"status": result.status_code, "core_load_delta": cache.stats()["loads"] - before}
            if result.status_code not in (200, 409) or prefetch["core_load_delta"]:
                raise RuntimeError("Unexpected resident prefetch result")

        if i >= warmup:
            for name, ms in timings.items():
                samples.setdefault(name, []).append(ms)
            observations.append({
                "initial_response_bytes": initial_bytes, "deferred_counts": deferred,
                "initial_analysis_cached": preview.get("analysis_cached"),
                "initial_metrics": initial_metrics,
                "after_initial": initial_stats, "after_sections": after_sections,
                "after_warm_upload": after_warm, "prefetch": prefetch,
            })

    # Compare full and deferred content in a separate, untimed pass.
    coordinator.clear_all()
    client = app.test_client()
    preview = require_ok(upload(client, vendor, source), "parity deferred")
    full_response, full_ms = timed(lambda: upload(client, vendor, source, defer=False))
    full = require_ok(full_response, "parity full")
    parity = {}
    for section, count in preview.get("deferred_sections", {}).items():
        if not count:
            continue
        rows = require_ok(section_call(client, preview, vendor, section), f"parity {section}")["rows"]
        full_rows = full.get("sections", {}).get(section, [])
        parity[section] = {"declared": count, "actual": len(rows), "full": len(full_rows),
                           "equal": rows == full_rows, "sha256": fingerprint(rows)}
    isolated = section_call(app.test_client(), preview, vendor, "addresses").status_code
    if isolated == 200:
        raise RuntimeError("Cross-session digest accepted")
    cache.evict(vendor, preview["source_digest"])
    before = cache.stats()["loads"]
    miss_status = None
    miss_loads = None
    if not legacy:
        miss_status = section_call(client, preview, vendor, "addresses", prefetch=True).status_code
        miss_loads = cache.stats()["loads"] - before
        if miss_status != 409 or miss_loads != 0:
            raise RuntimeError("Prefetch restored an evicted core or failed to skip")
    recovery, recovery_ms = timed(lambda: section_call(client, preview, vendor, "addresses"))
    # An oversized source may not fit the sealed store either. Report, do not hide.
    return {
        "vendor": vendor, "size": size, "source_label": label,
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "source_bytes": len(source.encode("utf-8")), "timings": {k: summarize(v) for k, v in samples.items()},
        "observations": observations, "full_preview_warm_ms": round(full_ms, 3),
        "full_preview_response_bytes": len(full_response.data), "deferred_parity": parity,
        "cross_session_status": isolated, "prefetch_miss_status": miss_status,
        "prefetch_miss_core_load_delta": miss_loads,
        "foreground_recovery": {"status": recovery.status_code, "ms": round(recovery_ms, 3),
                                "core_load_delta": cache.stats()["loads"] - before},
        "final_cache": coordinator.stats(), "peak_rss_bytes": peak_rss_bytes(),
        "native_status": native_status(),
    }


def pressure():
    """Use real local entry/byte limits; six distinct valid configurations."""
    source, _ = build_source("fortigate", "medium")
    app = make_app()
    client = app.test_client()
    cache = app.extensions["analysis_cache"]
    items = []
    sources = [source + f'\nconfig system global\n    set hostname "bench-{i}"\nend\n' for i in range(6)]
    for i in [0, 1, 0, 2, 3, 4, 5, 0]:
        response, ms = timed(lambda: upload(client, "fortigate", sources[i]))
        preview = require_ok(response, "pressure upload")
        items.append({"source": i, "digest": preview["source_digest"], "ms": round(ms, 3),
                      "analysis_cached": preview.get("analysis_cached"), "stats": cache.stats()})
    if len({item["digest"] for item in items}) != 6:
        raise RuntimeError("Pressure fixtures did not produce six unique digests")
    return {"scenario": "local_pressure_A_B_A_C_D_E_F_A", "steps": items,
            "peak_rss_bytes": peak_rss_bytes()}


def server():
    """Exercise default public concurrency controls; 429 is expected overload."""
    source, _ = build_source("fortigate", "small")
    groups = []
    for concurrency in (1, 2, 4):
        app = make_app("public")

        def call(i):
            client = app.test_client()
            text = source + f'\nconfig system global\n    set hostname "server-{i}"\nend\n'
            response, ms = timed(lambda: upload(client, "fortigate", text))
            return {"status": response.status_code, "ms": round(ms, 3)}

        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            results = list(pool.map(call, range(concurrency)))
        groups.append({"concurrency": concurrency, "requests": results,
                       "stats": app.extensions["analysis_cache"].stats()})
        if any(item["status"] not in (200, 429) for item in results):
            raise RuntimeError(f"Unexpected server status at concurrency {concurrency}")
    return {"scenario": "public_distinct_source_concurrency", "groups": groups,
            "peak_rss_bytes": peak_rss_bytes()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vendor", default="fortigate")
    parser.add_argument("--size", default="small")
    parser.add_argument("--repeat", type=int, default=10)
    parser.add_argument("--warmup", type=int, default=1)
    parser.add_argument("--legacy", action="store_true")
    parser.add_argument("--scenario", choices=("preflight", "lifecycle", "pressure", "server"), default="lifecycle")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    module = Path(fwmigrate.__file__).resolve()
    helper = Path(sys.modules[build_source.__module__].__file__).resolve()
    expected_src = (ROOT / "src").resolve()
    expected_scripts = (ROOT / "scripts").resolve()
    print(f"Checkout: {ROOT}", flush=True)
    print(f"Backend import: {module}", flush=True)
    print(f"Benchmark helper import: {helper}", flush=True)
    if not module.is_relative_to(expected_src) or not helper.is_relative_to(expected_scripts):
        raise RuntimeError(
            f"Wrong checkout imported: expected {expected_src} and {expected_scripts}; "
            f"got {module} and {helper}"
        )
    if args.scenario == "preflight":
        source, _ = build_source("fortigate", "small")
        app = make_app()
        client = app.test_client()
        preview = require_ok(upload(client, "fortigate", source), "preflight upload")
        rows = require_ok(section_call(client, preview, "fortigate", "addresses"), "preflight section")
        result = {"scenario": "preflight", "checkout": str(ROOT),
                  "backend_origin": str(module), "helper_origin": str(helper),
                  "address_rows": len(rows["rows"])}
        if not rows["rows"]:
            raise RuntimeError("Preflight returned no address rows")
    else:
        result = (pressure() if args.scenario == "pressure" else server() if args.scenario == "server"
                  else lifecycle(args.vendor, args.size, args.repeat, args.warmup, args.legacy))
    result["native_mode"] = os.environ.get("FWMIGRATE_NATIVE_MODE")
    args.output.write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    print("Completed", args.scenario, args.vendor, args.size)


if __name__ == "__main__":
    main()
