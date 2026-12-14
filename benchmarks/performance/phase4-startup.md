# Phase 4 — Desktop startup and dependency optimization

## Changes

- Kept the native launcher, WebView2, and backend startup parallel. Existing static-first serving and frontend lazy chunks remain in place; capability discovery is the only automatic startup API request.
- Deferred the stdlib `wsgiref` server import until the fallback server is selected.
- Deferred FortiGate parser, tokenizer, and portable CLI imports until a portable CLI request. Parser errors still return HTTP 400.
- Fixed missing GDI and UxTheme link libraries in the Nuitka updater build so that the hybrid acceptance build completes.
- No React, asset-cache, or virtual-host changes were justified by the current startup measurements.

## Packaged startup results

Warm medians from the saved desktop startup benchmark. Baseline has 30 warm runs; each Phase 4 package has four. These are directional comparisons, not cold-OS measurements.

| Metric | Saved baseline | PyInstaller | Nuitka hybrid |
| --- | ---: | ---: | ---: |
| Frontend shell interactive | 962 ms | 891 ms | 1,028 ms |
| Native first paint | 70.7 ms | 62.8 ms | 70.3 ms |
| Capabilities ready | 1,091 ms | 1,043 ms | 1,216 ms |
| Peak sampled process-tree working set | 425.2 MiB | 429.5 MiB | 426.8 MiB |
| Staged application size | — | 79.7 MiB | 88.3 MiB |
| Installer size | — | 34.1 MiB | 43.8 MiB |

PyInstaller reduced native first paint by 11% and capabilities readiness by 4% against the saved baseline. Its sampled memory is about 1% higher. The Nuitka hybrid was slower on shell readiness and capabilities, with a larger stage and installer.

## First-operation comparison

Three packaged runs per variant posted the same deterministic synthetic FortiGate configuration to `/api/preview`; each returned HTTP 200 with the same response size.

- PyInstaller: preview latency p50 684 ms, p95 767 ms; launch-to-preview p50 1,220 ms; sampled backend peak RSS p50 78.4 MiB.
- Nuitka hybrid: preview latency p50 823 ms, p95 908 ms; launch-to-preview p50 1,300 ms; sampled backend peak RSS p50 82.4 MiB.

The saved baseline does not contain a first-preview measurement, so this confirms both packaged paths work and compares the variants, but cannot quantify first-operation regression against baseline. No firewall configuration or credential data was used or written to the report.

## Validation and gate

- Both acceptance installers built; PyInstaller staged six native extensions and Nuitka staged twenty.
- Startup benchmark: five successful runs per package (one first observation and four warm); each exited cleanly with no remaining process.
- Focused backend tests: 45 passed. Ruff checks passed for the changed Python files.
- The provisional 15–25% first-render and 10–20% readiness targets were not reached by the PyInstaller candidate. Its first paint and readiness did improve, while the synthetic first-operation benchmark is available only for the two new package builds. Keep PyInstaller as the stable packaging baseline; the measurements do not support promoting Nuitka as the faster option on this machine.

Detailed measurements are in `desktop-startup-baseline/startup-benchmark.json`, `phase4-pyinstaller-startup/startup-benchmark.json`, `phase4-nuitka-startup/startup-benchmark.json`, and `phase4-packaged-first-operation.json`.
