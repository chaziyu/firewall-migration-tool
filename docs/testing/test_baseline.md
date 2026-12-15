# Phase T Test & Performance Baseline

**Recorded on:** 2026-12-14  
**Starting HEAD:** `d5e4379` (following Phase 7G on `main`)  
**Host environment:** Windows, 8 logical CPUs, Python 3.14.10 (`pytest 9.2.0`), Node `>=24.22.1`

## 1. File & Case Inventory

| Surface | Files | Test Cases | Passed | Failed | Skipped | Subtests |
| --- | --- | --- | --- | --- | --- | --- |
| Backend (`tests/`, `FWMIGRATE_NATIVE_MODE=required`) | 239 `test_*.py` (248 `.py` total) | 1903 collected | 1902 | 0 | 1 | 21 |
| Backend (`tests/`, `FWMIGRATE_NATIVE_MODE=off`) | 239 `test_*.py` (248 `.py` total) | 1898 collected | 1893 | 0 | 5 | 21 |
| Frontend (`src/frontend/tests/`) | 24 `*.test.mjs` (25 `.mjs` total) | 215 | 215 | 0 | 0 | — |

Notes:
- The 1 skipped test in native mode on Windows is `tests/web/test_gunicorn_config.py::test_gunicorn_launch_and_worker_overrides` (`sys.platform == 'win32'`).
- In `FWMIGRATE_NATIVE_MODE=off`, `test_parser_streaming.py` omits the 5 native-backend parametrized cases (1898 collected vs. 1903) and 4 additional native-only tests skip.

## 2. Execution Time & Worker Benchmarking

### Backend (`pytest`)

| Mode | Workers | Pytest Duration | Total Wall Time | Notes |
| --- | --- | --- | --- | --- |
| `FWMIGRATE_NATIVE_MODE=required` | 1 (`-q`) | 199.92s | 207.37s | Baseline single-process |
| `FWMIGRATE_NATIVE_MODE=required` | 2 (`-n 2`) | 116.48s | 117.35s | 1.72× speedup vs. `-n 1` |
| `FWMIGRATE_NATIVE_MODE=required` | 4 (`-n 4`) | 85.12s | 85.81s | 2.35× speedup vs. `-n 1` |
| `FWMIGRATE_NATIVE_MODE=off` | 1 (`-q`) | 188.19s | 196.03s | 5 skipped |
| `FWMIGRATE_NATIVE_MODE=off` | 2 (`-n 2`) | 128.84s | 129.69s | 5 skipped |

### Frontend (`src/frontend/`)

| Check | Command | Duration | Notes |
| --- | --- | --- | --- |
| Unit & component suite | `npm test` | 16.51s (runner: 15.94s) | 215/215 passed; logs `WebSocket server error: Port 24678 is already in use` from concurrent `createSharedVite()` servers |
| Lint | `npm run lint` | 16.86s | `eslint .` |
| Production build | `npm run build` | 11.31s (`vite build`: 726ms) | `tsc -b && vite build` |

## 3. Code Coverage & Resource Consumption

Measured with `FWMIGRATE_NATIVE_MODE=required python -m pytest -n 2 -q --cov=fwmigrate --cov-branch`:
- **Statement coverage:** `80.13%` (`67,535 / 84,278` lines)
- **Branch coverage:** `65.83%` (`21,816 / 33,138` branches)
- **Combined coverage (`coverage.py` TOTAL):** `76%`
- **Duration with branch coverage:** `157.22s` pytest
- **Observed worker RSS:**
  - Native `-n 4` (no coverage): ~`190–249 MB` per worker (~`906 MB` across 4 workers mid-run)
  - Native `-n 2` (with `--cov-branch`): up to `888 MB` + `745 MB` across 2 workers (`1,633 MB` combined)

## 4. Slowest Tests (Native `-q --durations=50` Top 20)

| Duration | Test | Root Cause |
| --- | --- | --- |
| 3.88s | `tests/web/test_desktop_launcher.py::test_desktop_server_emits_ready_and_serves_static_index[wsgiref-True]` | Subprocess desktop server startup + 2 MB transfer |
| 3.83s | `tests/web/test_desktop_launcher.py::test_desktop_server_emits_ready_and_serves_static_index[wsgiref-False]` | Subprocess desktop server startup + auth negative checks |
| 3.50s | `tests/architecture/test_analysis_reporting_boundaries.py::test_obsolete_compatibility_shims_are_removed_and_never_imported` | Re-parses every `.py` file under `src/fwmigrate` and `tests` via `ast.parse` |
| 3.45s | `tests/web/test_simulators_api.py::test_config_diff_large_multipart_source_and_source_digest_cache` | Large config diff + multipart upload |
| 3.12s | `tests/architecture/test_source_reporting_contract.py::test_source_models_do_not_reintroduce_migration_fields` | Re-parses every `.py` file under `src/fwmigrate` via `ast.parse` |
| 2.87s | `tests/web/test_desktop_launcher.py::test_desktop_server_emits_ready_and_serves_static_index[waitress-True]` | Subprocess desktop server startup |
| 2.83s | `tests/architecture/test_application_boundaries.py::test_core_processing_modules_do_not_import_web_or_cli` | Re-parses every `.py` file across 8 core layers |
| 2.76s | `tests/web/test_desktop_launcher.py::test_desktop_server_emits_ready_and_serves_static_index[waitress-False]` | Subprocess desktop server startup |
| 1.95s | `tests/architecture/test_import_boundaries.py::test_vendor_source_and_reporting_layers_do_not_import_conversion` | Re-parses `vendors`, `source_reporting`, `extraction` |
| 1.72s | `tests/source_reporting/test_excel_pipeline_review_regressions.py::test_remaining_vendors_fast_and_full_excel_exports_use_streaming_workbook` | Multi-vendor analysis + fast/full Excel export |
| 1.64s | `tests/web/test_web_workspace.py::test_artifact_tampering_is_rejected_before_download[command_count]` | Repeated full app + migration pipeline setup |
| 1.59s | `tests/source_reporting/test_excel_pipeline_review_regressions.py::test_pan_route_diagnostics_stay_with_nested_owner_in_preview_and_excel` | PAN-OS analysis + Excel export |
| 1.49s | `tests/source_reporting/test_excel_pipeline_review_regressions.py::test_pan_credential_aliases_are_redacted_in_direct_snapshot_and_http_exports[full]` | PAN-OS analysis + Excel + HTTP export |
| 1.35s | `tests/web/test_web_source_reporting.py::test_excel_rejects_failed_collection_snapshot[fast-palo_alto-source1]` | `create_app` + HTTP upload |
| 1.34s | `tests/source_reporting/test_excel_pipeline_review_regressions.py::test_pan_feature_rows_retain_full_device_scope[full]` | PAN-OS analysis + Excel export |
| 1.32s | `tests/vendors/fortigate/test_excel_report.py::ExcelReportTest::test_full_column_widths_are_schema_based_and_hide_technical_columns` | Repeated `_SAMPLE_CONFIG` parse/extract/export |
| 1.32s | `tests/source_reporting/test_excel_pipeline_review_regressions.py::test_pan_policy_reference_display_does_not_join_nat_rule_of_same_name` | PAN-OS analysis + Excel export |
| 1.31s | `tests/vendors/fortigate/test_fortilink_topology.py::test_managed_switch_relationships_match_native_and_python_execution` | Native + Python full pipeline + fast/full Excel parity |
| 1.23s | `tests/source_reporting/test_excel_export_lifecycle.py::test_panos_full_builds_each_worksheet_once` | PAN-OS fixture analysis + full workbook export |
| 1.23s | `tests/vendors/fortigate/test_excel_report.py::ExcelReportTest::test_additional_settings_are_stable_across_repeated_exports` | Repeated `_SAMPLE_CONFIG` analysis + two exports |

## 5. CI Baseline (`.github/workflows/ci.yml`)

Currently, every push/PR to `main` (except `docs/**` and `*.md`) runs all 6 jobs unconditionally:
1. `lint`: installs `.[dev]` (including `pytest`, `psutil`, `waitress`, `requests`) + `compileall` + `ruff`.
2. `test`: compiles all 6 C++17 native extensions, runs `verify_native_runtime.py`, and runs the entire 1,903-test suite with `FWMIGRATE_NATIVE_MODE=required -n auto`.
3. `fallback`: **also** compiles all 6 C++17 native extensions and runs the entire test suite again with `FWMIGRATE_NATIVE_MODE=off -n auto`.
4. `docker-smoke`: unconditionally builds & smoke-tests the Linux Docker runtime image (45 min timeout) on every backend/frontend/test edit.
5. `release-dependencies`: unconditionally installs `.[dev,collection]` and runs `test_web_live_collection.py` on every edit.
6. `frontend`: runs `npm ci`, `npm test`, `npm run lint`, `npm run build` even on pure backend changes.

## 6. Identified Optimization Opportunities

1. **Duplicate CI suite execution:** `fallback` compiles native extensions and re-runs ~1,900 tests that have zero native/fallback variance. Splitting into `native` (`FWMIGRATE_NATIVE_MODE=required -n 2`), targeted `fallback` (`FWMIGRATE_NATIVE_MODE=off -m fallback -n 2`, without compiling C++ extensions), `parity` (dedicated native vs. Python equivalence), and path-filtered `docker-smoke` / `collection-extras` / `frontend` jobs with a required CI summary job and scheduled full-regression workflow cuts routine CI runner minutes significantly.
2. **Repeated AST scanning across `tests/architecture/`:** 9 separate files independently parse the same `src/fwmigrate/**/*.py` and `tests/**/*.py` trees (~15+ seconds single-worker). Centralizing a cached AST/import scanner in `tests/support/architecture.py` and removing the duplicate cross-pair import test eliminates most of that cost.
3. **Repeated fixture parsing, analysis, workbook generation, and `create_app()`:** `fortigate/test_excel_report.py`, `fortigate/test_excel_schema.py`, `palo_alto/test_excel_report.py`, `palo_alto/test_excel_export.py`, `test_excel_pipeline_review_regressions.py`, `tests/web/*`, and `test_check_release_manifest_key_pair.py` (RSA-3072 keygen) repeatedly construct immutable inputs and apps per test case.
4. **Fragmented vendor/conversion/web test files and historical phase names:** 59 Palo Alto files, 38 FortiGate files, 13 Cisco FTD files, 13 Juniper SRX files, `test_phase*` / `test_milestone*` / `test_bug_fixes*` names, and mixed analysis/transport tests inside `tests/web/`.
5. **Frontend Vite HMR port collision:** Multiple test files call `createSharedVite()` concurrently with default HMR WebSocket port `24678`; disabling HMR (`hmr: false`) in test SSR servers eliminates `Port 24678 is already in use` errors, while grouping `src/frontend/tests/` by domain clarifies ownership.

## 7. Post-Refactoring Verification & Comparison (Phase T8)

**Measured after Phase T1–T7 completion on equivalent Windows host (`8 logical CPUs`, Python `3.14.10`, Node `>=24.22.1`):**

### File & Case Inventory Before vs. After

| Metric | Baseline (`d5e4379`) | Post-Phase T (`94e1ff9`+) | Target | Delta |
| --- | --- | --- | --- | --- |
| Python test modules (`test_*.py`) | `239` (`248` `.py` total) | `177` (`215` `.py` total) | `160–185` | `-62` files (`-25.9%`) |
| Vendor breakdown (`PA / FG / ASA / FTD / SRX / CP`) | `59 / 38 / 8 / 13 / 13 / 4` (`135`) | `23 / 26 / 6 / 8 / 9 / 4` (`76`) | `~70–92` | `-59` vendor files (`-43.7%`) |
| Architecture test modules | `10` | `6` + `tests/support/architecture.py` | `6` | `-4` modules |
| Frontend test modules (`*.test.mjs`) | `24` (`25` `.mjs` total) | `22` (`23` `.mjs` total) | `18–24` | `-2` files |
| Native collected / passed / skipped (`-n 2`) | `1903` (`1902` / `1`, `21` subtests) | `1896` (`1895` / `1`, `21` subtests) | Preserved | `-7` duplicate cases logged in `removal_log.md` |
| Full fallback passed / skipped (`-n 2`) | `1893` / `5` | `1886` / `5` (`21` subtests) | Preserved | `-7` duplicates only |
| Statement coverage (`--cov=fwmigrate --cov-branch`) | `80.13%` (`67,535 / 84,278`) | `80.14%` (`67,538 / 84,278`) | Preserved | `+0.01%` |
| Branch coverage (`--cov=fwmigrate --cov-branch`) | `65.83%` (`21,816 / 33,138`) | `65.84%` (`21,818 / 33,138`) | Preserved | `+0.01%` |

### Execution Time & CI Workload Comparison

| Check / CI Job | Baseline | Post-Phase T | Improvement |
| --- | --- | --- | --- |
| Full native suite (`FWMIGRATE_NATIVE_MODE=required -n 2`) | `116.48s` | `116.74s` | Parity (`+0.2%`, 1,895 passed) |
| Full native suite with `--cov-branch` (`-n 2`) | `157.22s` | `146.98s` | `-10.24s` (`-6.5%`) |
| Native excluding parity (`ci.yml`: `-m "not parity" -n 2`) | Ran all `1903` cases | `1823 passed, 1 skipped` in `113.62s` | Deduplicated from parity job |
| Native parity (`ci.yml`: `-m parity -n 2`) | Ran inline twice across jobs | `72 passed` in `7.59s` | Isolated single run |
| Targeted fallback (`ci.yml`: `-m "fallback and not native" -n 2`) | `128.84s` (+ C++ build) | `102 passed` in `10.59s` (no C++ build) | `-91.8%` pytest duration + C++ build eliminated on routine PRs |
| Full fallback regression (`full-regression.yml` / `release-desktop.yml`) | `128.84s` (`-n 2`) | `117.69s` (`1886 passed, 5 skipped`) | `-8.7%` |
| Packaging marker subset (`-m packaging`) | `—` | `37 passed` in `3.82s` | Explicit release/desktop targeting |
| Frontend `node --test tests` (`215/215`) | `16.51s` | `13.82s` (runner) | `-16.3%` |
| CI path filtering & lightweight `lint` | Unconditional 6-job fan-out installing full `.[dev]` in `lint` | Path-filtered jobs via `dorny/paths-filter`, ruff-only `lint`, required `ci-summary` gate, weekly `full-regression.yml`, pre-packaging `verify-release` in `release-desktop.yml` | Eliminates redundant `fallback` build+suite, `docker-smoke`, `frontend`, and `collection-extras` runs on unrelated PRs (`>= 20–40%` routine CI runner-minute savings) |

## 8. Structural Refinement Baseline (S1.5.5 Closeout)

**Measured after S1.1–S1.5.5 completion and closeout test fixes on Windows (`Python 3.14.10`, `0` failures):**

- **Full native suite (`FWMIGRATE_NATIVE_MODE=required -n 2 -q`)**: `2,041 passed, 1 skipped` (`test_gunicorn_config.py`), `21 subtests passed` in `134.43s`.
- **Full fallback suite (`FWMIGRATE_NATIVE_MODE=off --ignore=tests/infrastructure/test_native_common_exts.py -n 2 -q`)**: `1,966 passed, 8 skipped, 21 subtests passed` in `135.40s` (including fixes to `CountingReferences.duplicate_keys` in `tests/vendors/fortigate/test_interface_topology.py`, `FWMIGRATE_NATIVE_MODE=auto` scoping in `test_feature_enabled_uses_existing_native_feature_flag`, and `@pytest.mark.native` off-mode guards in `test_juniper_native_command_store_prefix_and_batch` and `test_compact_ast_extraction_parity_and_release`).
- **Native parity (`FWMIGRATE_NATIVE_MODE=required -m parity -n 2 -q`)**: `73 passed` in `8.87s`.
- **Targeted fallback (`FWMIGRATE_NATIVE_MODE=off -m "fallback and not native" -n 2 -q`)**: `107 passed` in `12.05s`.
- **Packaging (`-m packaging`)**: `59 passed, 1983 deselected` in `7.37s`.
- **Scope boundary**: Structural refinement concludes at **S1.5.5**; **S1.6** and **S1.7** are **deferred** rather than completed.
