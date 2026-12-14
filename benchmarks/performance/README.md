# Phase 1 performance baseline

This baseline was captured before any HTTP server or analysis-cache changes.
It records the working tree at commit `b6430ebd38d38b1ecce4d69fefeeceeb6f86c99e`
on Windows 11 (`10.0.26300`), Python 3.14.10, AMD64, 8 logical CPUs, Intel
Core i7-8565U. The checkout had unrelated pre-existing local changes, so the
measurements describe the checked-out working tree rather than a clean commit.

All processing inputs were deterministic synthetic configurations. No customer
configuration or credentials were used. JSON Lines files contain timing,
resource, status, size, and hash data; normalized output fingerprints are
SHA-256 digests and do not contain source values.

## Files

- `phase1-small.jsonl`: six vendors, FAST and FULL pipeline, scale 1, three
  measured repeats and one warm-up per case.
- `phase1-medium.jsonl`: six vendors, FAST pipeline, scale 3, three repeats
  and one warm-up.
- `phase1-large.jsonl`: six vendors, FAST pipeline, scale 5, three repeats
  and one warm-up.
- `phase1-normalized-fingerprints-small.jsonl`: one scale 1 run per vendor
  with normalized extraction, preview, export structure, and conversion
  fingerprints.
- `phase1-fortigate-python.jsonl` and `phase1-fortigate-auto.jsonl`:
  scale 1 FortiGate Python-only versus native-auto comparison.
- `desktop-startup-first-observation/startup-benchmark.json`: primary startup
  report with zero harness warm-ups, one first observation, and 30 warm
  relaunches.
- `desktop-startup-baseline/startup-benchmark.json`: supplementary 31-run
  startup batch with one warm-up before its measured observations.
- `phase1-http-cold.jsonl` and `phase1-http-warm.jsonl`: Flask test-client
  route measurements with cold and warm analysis-cache states. These measure
  response generation separately from in-process body consumption. They do
  not measure TCP transfer time, connection reuse, or actual connection count.
- `phase1-http-warm-concurrency4-rejected.jsonl`: overload characterization;
  the existing two-export concurrency limit returned HTTP 429 for excess work.

The general pipeline records sanitization, analysis, preview, preview
serialization, conversion planning, Excel generation, CPU time, peak RSS,
thread count, cache counters, output sizes, and Excel structure. ASA, FTD, and
Check Point expose total analysis time rather than separate parser, extraction,
and validation timings. The HTTP measurements use Flask's in-process test
client and report `connection_count: null` by design. Phase 2 must measure TCP
connections with a real WSGI server before drawing transport conclusions.

## Results and limits

All small, medium, and large pipeline runs returned HTTP 200 for every repeat;
all applicable conversion planners completed without errors. The small and large results
are recorded per case in their JSONL files. At scale 5, the slowest measured
case was Palo Alto: p50 analysis 5.36 s, preview 5.39 s, conversion planning
26.86 s, Excel generation 17.37 s, and peak process RSS 795.5 MB. The scale 5
FortiGate case used p50 2.11 s for analysis, 2.62 s for preview, 10.79 s for
conversion planning, and 1.82 s for Excel generation, with peak RSS 412.9 MB.
These are local synthetic workload results, not appliance or customer-file
performance guarantees.

Cold HTTP-cache runs recorded three misses per vendor; warm runs recorded six
hits per vendor. Warm requests all returned HTTP 200. The test-client body
consumption measurements are sub-millisecond and are not network transfer
benchmarks. Concurrency four exceeded the existing export semaphore of two and
produced HTTP 429 responses for excess requests; this is a baseline behavior,
not a newly introduced regression.

FortiGate Python-only and native-auto runs produced equal canonical extraction,
preview, export-structure, and conversion-plan fingerprints. On this scale 1
synthetic case, median analysis was 0.425 s in Python-only mode and 0.251 s in
native-auto mode. This single case establishes parity evidence, not a general
speedup claim.

The installed PyInstaller executable was version 0.0.24, matching the project,
with SHA-256 `e84864d5b02044d547b71e2958e44a05ddaeb549f6abcc8a0aa8ad296edde1b2`.
The primary startup batch completed 31/31 measured launches successfully, with
no failed shutdowns or leftover process IDs. On the HP EliteBook 830 G6 under
Windows 11, the first observation recorded 739 ms to frontend shell, 64 ms to
native first paint, 758 ms to capabilities, 435 MB sampled working set, and
150 process-tree threads. Across 30 warm relaunches, shell readiness was
1,172 ms p50 / 1,717 ms p95; native first paint was 93 ms p50 / 115 ms p95;
capabilities readiness was 1,296 ms p50 / 1,813 ms p95. Warm process-tree
working set was 442 MB p50 / 453 MB p95, and thread count was 150 p50 / 153
p95. No first API operation happened during idle startup, so that metric has no
samples.

These groups mean first process observation versus relaunches, not cold versus
warm Windows boots. The harness does not reboot or reset the Windows file
cache, and the zero-harness-warm-up batch followed another startup batch. A
controlled OS-cold measurement remains uncollected. The benchmark records
native first paint, frontend shell, HTTP bind, Flask readiness, capabilities,
first successful API operation when one occurs, shutdown, process-tree
CPU/RSS/thread count, and per-run trace events. This run used WebView2
`158.0.4370.61`, Defender enabled, the Balanced power scheme, and 50 ms sample
intervals.

## Reproduction

Run from the repository root with `.venv`:

```powershell
.venv\Scripts\python.exe scripts\benchmark_excel_exports.py --vendor all --profile FAST --workload synthetic --scale 1 --mode pipeline --repeat 3 --warmup 1 --output benchmarks/performance/phase1-small.jsonl
.venv\Scripts\python.exe scripts\benchmark_excel_exports.py --vendor all --profile FAST --workload synthetic --scale 3 --mode pipeline --repeat 3 --warmup 1 --output benchmarks/performance/phase1-medium.jsonl
.venv\Scripts\python.exe scripts\benchmark_excel_exports.py --vendor all --profile FAST --workload synthetic --scale 5 --mode pipeline --repeat 3 --warmup 1 --output benchmarks/performance/phase1-large.jsonl
```

Use `scripts/benchmark_desktop_startup.py --help` for installed-build
measurement options. The startup run uses the matching installed PyInstaller
build and requires that the application is not already running because each
measurement launches and quits its own instance.
