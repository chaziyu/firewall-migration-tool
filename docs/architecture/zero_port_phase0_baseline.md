# Zero-Port Phase 0 Baseline

Date: 2026-12-11

## Scope

- Local repository audit and synthetic workloads only. No firewall devices or customer backup directories were accessed.
- API routes are enumerated in [zero_port_phase0_http_routes.csv](zero_port_phase0_http_routes.csv). Regenerate with `.venv\Scripts\python.exe scripts\audit_zero_port_phase0_routes.py`.
- Frontend API entry points are `src/frontend/src/api/client.ts` and `src/frontend/src/api/transports/{http,ipc}.ts`; feature callers are under `src/frontend/src/features/source`, `migration`, and `tsf`.
- Native bridge contracts are declared by `PyWebViewApi` in `src/frontend/src/utils/desktop.ts`. The legacy Python bridge is `scripts/desktop_launcher.py:DesktopApi`; the C++ bridge is `scripts/native_launcher/main.cpp:ProcessBridgeMessage`.
- The bridge currently covers file open/save/download, update handoff, render notification, and IPC calls. The IPC mode additionally uses file and artifact tokens.

## API and Flask dependency inventory

- Flask currently exposes **184 API routes**. The generated CSV records method, path, and endpoint name.
- `src/fwmigrate/web.py:create_app` registers frontend, diagnostics, sanitization, portable CLI, simulator, TSF, update, chat, and migration route modules. Migration pair routes account for 136 of the 184 route entries; TSF has 17; source operations have 11.
- Flask request/context coupling remains concentrated in `src/fwmigrate/web_api/` and `src/fwmigrate/web_support/`. The modules still referencing Flask request/context APIs include migration pair route modules, `source.py`, `simulators.py`, `tsf.py`, `diagnostics.py`, `chat.py`, `request_source.py`, `chat_service.py`, `request_controls.py`, and `update_service.py`.
- Shared services already present: `SourceApplicationService`, a migration review-state adapter, and pure policy/route/packet simulator functions. Those cover only part of the API surface; migration, TSF, diagnostics, and chat have not been fully separated.
- A current bridge/API list is not the same as transport parity: most HTTP routes are not registered in the desktop IPC dispatcher yet.

## Performance baseline

Environment: Windows 11 build 10.0.26300, Intel Core i7-8565U (4 cores / 8 logical), Python 3.14.7, Node 26.13.1, OpenPyXL 3.1.5, lxml enabled. Each benchmark case ran in a fresh Python process, with one warm-up, three timed samples, and a separate memory pass.

| Vendor / workload | Profile | Analysis median / p95 (s) | Excel median / p95 (s) | Total median / p95 (s) | Peak RSS (MiB) | Traced pipeline / export peak (MiB) |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| FortiGate synthetic, 466 KB, 20,436 lines, 4,104 source records | Fast | 0.230 / 0.240 | 0.155 / 0.165 | 0.419 / 0.440 | 126.2 | 24.6 / 4.2 |
| FortiGate synthetic, same input | Full | 0.237 / 0.248 | 0.382 / 0.385 | 0.656 / 0.664 | 133.0 | 26.2 / 9.1 |
| PAN-OS synthetic, 688 KB, 3,000 typed objects, 0 validation findings | Fast | 0.736 / 0.755 | 0.697 / 0.714 | 1.490 / 1.502 | 134.9 | 36.9 / 5.2 |
| PAN-OS synthetic, same input | Full | 0.800 / 0.943 | 1.330 / 1.347 | 2.166 / 2.410 | 143.8 | 44.0 / 12.4 |

Repeat commands:

```powershell
.venv\Scripts\python.exe scripts\benchmark_excel_exports.py --vendor fortigate --profile both --scale 1 --repeat 3 --warmup 1 --measure-memory
.venv\Scripts\python.exe scripts\benchmark_excel_exports.py --vendor palo_alto --profile both --workload synthetic --scale 1 --repeat 3 --warmup 1 --measure-memory
```

The FortiGate workload contains 1,000 addresses, 500 address groups, 500 services, and 2,000 policies. The PAN-OS synthetic workload contains 1,000 addresses and 2,000 policies. All cases completed and produced workbooks that OpenPyXL could reopen. PAN-OS `--workload synthetic` was added to the existing benchmark script so the baseline is repeatable and not dominated by the small 4 KB sample fixture.

`analysis_seconds` measures `reporter.analyze_source` after the benchmark's outer source sanitization; total time includes that outer sanitization. Per-stage timings are emitted in each result's `analysis_metrics`. Peak RSS includes the process and input; `tracemalloc` is a separate pass and excludes imports and the pre-existing input string. These are local synthetic Python measurements, not packaged EXE or live-device timings.

This is a baseline of the current checkout. Phase 1–4 edits were already present, so no pre-change performance result is available for a before/after comparison. The benchmark measures the Python pipeline and does not measure IPC or WebView2 overhead.

## Regression baseline

- Frontend: `npm test` — 172 passed, 0 failed.
- Python: `.venv\Scripts\python.exe -m pytest -q` — 1,631 passed, 1 skipped, 21 subtests passed in 150.04 s.
- Static checks: full Ruff and compileall passed; frontend lint and production build passed.

## Phase 0 exit status

- API/bridge map and Flask-coupling inventory: recorded.
- FortiGate and PAN-OS parse/extract/export timing and memory baseline: recorded with reproducible commands.
- Full Python and frontend regression suites: passed.
- Limits: no real configurations, packaged desktop measurements, or native/browser end-to-end timings are included.
