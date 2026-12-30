# FortiGate Application Layer Refactoring — A1 Baseline

- **Branch:** `refactor/fortigate-application`
- **Base commit (accepted Reporting P10):** `f568f25a9f01754be874a99fe0e4adeae16a6573`
- **Reviewed planning baseline:** `a9c64be91e22fa8fc7f046a376c95d5527f75fe4`
- **Artifacts:**
  - `docs/baselines/fortigate_application_a1_metrics.json`
  - `docs/baselines/fortigate_application_a1_snapshot.json`
  - `scripts/benchmarks/benchmark_fortigate_application.py`

## Scope & Inherited Status

- EXE packaging, Static Web builds, browser/WASM acceptance, and deployment are excluded (maintainer-owned).
- Reporting P10 (`f568f25`) retired `vendors/fortigate/report_values.py` and established `vendors/fortigate/reporting/` plus analysis-owned lazy `ReportContext`.
- Validation V6–V9 is recorded as source-level PASS in `docs/baselines/fortigate_validation_v9.md`. The earlier full FortiGate run recorded there had 628 passed and 3 failed before targeted fixes verified in focused tests.

## Entry-Point & Ownership Inventory (Baseline)

| Module | Lines | Ownership / A1 Findings |
|---|---:|---|
| `src/fwmigrate/application/source/intake.py` | 534 | Mixes pure vendor detection (`detect_source_vendor`, regexes/markers) with orchestration; duplicates reporter lazy-load/timing block across cached, uncached, and digest-restore paths; duplicates cache estimation timing delta. |
| `src/fwmigrate/application/source/session.py` | 598 | Authoritative authorization, provenance, generation checks, and cache coordination. High-risk boundary; retain intact. |
| `src/fwmigrate/application/source/preview.py` | 325 | Reads FortiGate-native `entry.analysis.extracted.config.objects.address_groups`, `entry.analysis.derived.services.services`, and `fortigate_profile_collection` directly during deferred count dispatch. |
| `src/fwmigrate/application/source/object_evidence.py` | 192 | Contains FortiGate-specific `fortigate_edges()` and `address_rows()` directly inside shared application code (unlike Check Point, which delegates to `vendors/checkpoint/object_evidence.py`). |
| `src/fwmigrate/application/source/analysis.py` | 132 | Orchestrates object workspace, lifecycle, and where-used search. |
| `src/fwmigrate/application/source/export.py` | 88 | Transport-independent Excel export and artifact naming. |
| `src/fwmigrate/vendors/fortigate/source_report.py` | 146 | Canonical pipeline: parse, extract, derive, validate once; owns lazy `ReportContext`. |
| `src/fwmigrate/web_support/request_source.py` | 265 | Duplicates `_ensure_source_size` from `SourceIntakeService`. |
| `src/fwmigrate/web_api/source.py` | 496 | HTTP adapter delegating to application services. |

## Stage Call Counts (All 9 Synthetic Fixtures)

- Cold analysis (`SourceIntakeService.analyze`): `parse=1`, `extraction=1`, `derived_views=1`, `validation=1`, `cache_hit=False`.
- Warm reuse (intake + deferred preview + sections + paging + duplicates + usage + where-used + Fast/Full Excel): `parse=0`, `extraction=0`, `derived_views=0`, `validation=0`, `cache_hit=True`.

## Key Baseline Medians (ms)

| Fixture | Cold intake | Warm intake | Digest | Deferred preview | Addr page | Addr search | Usage | Fast Excel | Full Excel |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `identity_authentication_full.conf` | 3.254 | 0.180 | 0.016 | 0.713 | 0.005 | 0.005 | 0.011 | 8.301 | 12.477 |
| `multi_vendor_explicit.conf` | 5.375 | 0.290 | 0.016 | 1.082 | 0.054 | 0.104 | 0.034 | 15.819 | 18.689 |
| `p0_edge_cases.conf` | 4.019 | 0.253 | 0.020 | 0.925 | 0.036 | 0.053 | 0.028 | 13.006 | 16.497 |
| `p0_migration_critical.conf` | 6.204 | 0.430 | 0.019 | 1.471 | 0.046 | 0.075 | 0.033 | 15.868 | 20.176 |
| `r1-managed-switch-topology` | 23.023 | 1.541 | 0.020 | 6.069 | 0.005 | 0.005 | 0.011 | 19.865 | 29.611 |
| `validation-empty` | 1.365 | 0.069 | 0.020 | 0.341 | 0.005 | 0.005 | 0.011 | 6.589 | 9.245 |
| `validation-edge-unknown` | 3.264 | 0.173 | 0.019 | 0.772 | 0.032 | 0.057 | 0.025 | 12.405 | 15.901 |
| `validation-edge-746` | 3.948 | 0.171 | 0.019 | 0.960 | 0.033 | 0.059 | 0.026 | 13.012 | 15.186 |
| `validation-native-backup` | 2.570 | 0.113 | 0.019 | 0.829 | 0.019 | 0.019 | 0.017 | 10.275 | 13.755 |

No semantic changes were made in A1.
