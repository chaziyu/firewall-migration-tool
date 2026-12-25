# Backend Refactor Baseline — Phase A

## Scope and provenance

- Baseline: main at 3209959b58c8fc4f1b60a90513b9358e41731a5d, 2026-12-16.
- Scope: tracked Python files under src/fwmigrate; excludes tests, scripts, frontend and native C++.
- Source evidence: complete GitHub file tree and selected source files at this commit. Full checkout, AST scan, lint, test and runtime execution were unavailable in the review environment. Pending metrics are not zero or passing.
- No production logic or migration semantics changed.

## Measured inventory

| Area | Python files |
| --- | ---: |
| vendors | 553 |
| conversion | 497 |
| application | 37 |
| collection | 32 |
| analysis | 30 |
| web_api | 24 |
| source_reporting | 18 |
| tsf | 15 |
| web_support | 13 |
| infrastructure | 7 |
| sanitization | 3 |
| extraction | 2 |
| native_runtime | 1 |
| Top-level files | 3 |
| Total | 1235 |

Includes 201 package markers. 97 non-marker Python files are smaller than 1,000 bytes. There are 14 directional migration pairs. Size alone is not a defect.

## Sampled large modules

Physical lines include comments and blanks; this is not an exhaustive LOC ranking.

| Path relative to src/fwmigrate | Lines | Review candidate |
| --- | ---: | --- |
| analysis/maintenance/lifecycle.py | 1301 | Vendor evaluation, catalogs, shared cache |
| analysis/traffic/packet_trace.py | 1033 | Vendor traces and shared return path |
| conversion/cisco_asa_to_fortigate/planning/nat.py | 1026 | Operand resolution, NAT forms, ordering |
| vendors/fortigate/export/excel.py | 986 | Workbook, sheet writers, summary |
| source_reporting/fast_xlsx.py | 977 | Style registry, worksheet, writer |
| sanitization/config_anonymizer.py | 973 | Mapping, detection, handlers, verification |
| conversion/cisco_asa_to_fortigate/planning/services.py | 961 | Service parsing and planning |
| vendors/fortigate/relationships/references/broken.py | 911 | Domain checks; reuse one reference index |
| conversion/cisco_asa_to_palo_alto/planning/policies.py | 816 | Explicit ACL, implicit policy, VPN bypass |
| vendors/juniper_srx/export/excel_rows.py | 776 | Section row builders |
| conversion/fortigate_to_palo_alto/target/target_object_reuse.py | 671 | Object matching and collision domains |
| vendors/palo_alto/web_report.py | 669 | Section builders; preserve deferred paths |
| vendors/juniper_srx/resolver.py | 646 | Reference resolution |
| conversion/fortigate_to_palo_alto/design/deterministic.py | 513 | Draft construction and approval |
| vendors/palo_alto/export/excel_schema.py | 1308 | Declarative schema; no automatic split |

## Known structural debt

- Juniper uses transforms/ while most vendors use transform/.
- Model locations vary (model/source.py versus source_model.py); parser names reflect different syntaxes.
- PAN-OS preview is a single module; FortiGate uses section-specific builders.
- ASA-to-FortiGate and ASA-to-PAN-OS use converter.py and dedicated semantics/validation packages. Confirm responsibilities before renaming.
- Target files sometimes repeat the directory prefix.
- The archived S1.5.5 closeout records 98 legacy cross-domain relative imports across 39 files at S1.5.5; this is historical, not a fresh count.
- Current blocking Ruff checks are E9 and F; new quality checks remain advisory.

## Reproduce the baseline

Run on a clean checkout with Python 3.14. Keep generated reports outside tracked source directories; do not include customer configs or credentials.

```sh
python -m scripts.audits.audit_backend_structure --json-out backend-structure.json
python -m pytest tests/tooling/test_audit_backend_structure.py tests/architecture -q
ruff check src tests scripts
ruff check src/fwmigrate --select I,N,C90,PLR0912,PLR0915,B --output-format json
python -m compileall -q src tests scripts
```

The audit reports physical LOC, function size, AST branch-complexity estimate, package depth, naming candidates, internal static import cycle witnesses and exact function-body duplication candidates. These are review signals, not proof of semantic duplication or runtime circular imports. Existing architecture tests are authoritative for forbidden dependencies. Do not mass-auto-fix advisory lint findings.

Reuse existing performance tooling:

```sh
python -m scripts.benchmarks.benchmark_e2e --vendor all --size small,medium --concurrency 1,2,4 --json-out backend-e2e.json
python -m scripts.benchmarks.benchmark_desktop_startup --help
python -m scripts.benchmarks.benchmark_desktop_http --help
python -m scripts.benchmarks.benchmark_excel_exports --help
```

Compare the original baseline commit and each refactor on the same machine, interpreter, dependencies, fixtures, native mode, worker count, cache settings, repetitions and build type. Record median/p95, peak RSS, cold/warm startup, analysis, preview/section, export and cache usage. `benchmark_excel_exports.py` reports `native_mode`, `excel_rows_native_active`, and `native_runtime` (from `fwmigrate.native_runtime.native_status()`) for all six vendors so benchmark results reflect actual native extension activation rather than environment variables alone. Keep packaged Windows desktop and local web results separate. Use existing Regression workflow for native required/off and parity checks.

## Evidence status

| Metric | Status |
| --- | --- |
| File inventory | Measured from complete Git tree |
| Sampled LOC | Measured from selected source files |
| Full AST inventory, complexity, imports, duplication | Pending full checkout |
| Advisory lint, architecture tests, regression | Pending |
| Runtime latency, RSS, cache, desktop packaging, parity | Pending |

Do not start behavior-sensitive decomposition until applicable correctness and performance baselines are captured. Unexplained regressions block the affected refactor. Preserve output order, identities, source immutability, secret handling, native parity and cache ownership. Thresholds in [backend architecture](../architecture/backend.md) are review triggers, not mandatory file-size limits.

## UI branch integration note

The original snapshot above remains tied to 3209959b58c8fc4f1b60a90513b9358e41731a5d. The integration base is compact-enterprise-ui at 0e6a8f352231e4f82a85600a847cfdfff80ba168. Cache, preview and frontend changes after the original snapshot are not represented by its metrics. Run a fresh static audit and same-environment runtime benchmark before Phase B; record results separately with their actual commit and workload. No new runtime measurements are claimed here.

## Phase B0 — current UI branch snapshot

- Revision: 45569afbb9e804329d3356b985f37e3a937738e9; recorded 2026-12-16 UTC.
- Environment: Linux-7.0.0-1020-azure-x86_64-with-glibc2.43, Python 3.14.10, native mode off; GitHub-hosted Linux runner. Synthetic small workloads, one warmup and three measured repetitions, concurrency 1. Times are medians; RSS is process peak. These are smoke measurements, not Windows packaged acceptance.
- Baseline architecture and audit tests passed.

| Metric | Measured |
| --- | ---: |
| Python files | 1235 |
| Package markers | 201 |
| Physical LOC | 173312 |
| Modules >600 LOC | 30 |
| Functions >100 LOC | 274 |
| Functions complexity >15 | 845 |
| Naming candidates | 13 |
| Static cycle witnesses | 22 |
| Cross-domain relative imports | 101 |
| Files with cross-domain relative imports | 41 |
| Parse errors | 0 |

| Vendor | Analysis ms | Preview ms | Excel ms | Pipeline ms | Peak RSS MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| fortigate | 376.36 | 294.542 | 583.266 | 1503.239 | 228.39 |
| juniper_srx | 2204.262 | 182.228 | 1231.077 | 4347.91 | 294.84 |

## Phase B1–B3 candidate

Seven target modules renamed, Juniper transform package renamed, 101 baseline cross-domain relative imports normalized with resolved-AST equivalence checks. No changes to function bodies other than import paths. Current candidate measured in the same job before the final import-only commit. Targeted fallback, architecture and tooling tests passed.

| Metric | B0 | Candidate |
| --- | ---: | ---: |
| Python files | 1235 | 1235 |
| Package markers | 201 | 201 |
| Physical LOC | 173312 | 173312 |
| Modules >600 LOC | 30 | 30 |
| Functions >100 LOC | 274 | 274 |
| Functions complexity >15 | 845 | 845 |
| Naming candidates | 13 | 6 |
| Static cycle witnesses | 22 | 22 |
| Cross-domain relative imports | 101 | 0 |
| Files with cross-domain relative imports | 41 | 0 |
| Parse errors | 0 | 0 |

| Vendor | B0 pipeline ms | Candidate pipeline ms | B0 peak RSS MiB | Candidate peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| fortigate | 1503.239 | 1489.803 | 228.39 | 226.75 |
| juniper_srx | 4347.91 | 4353.539 | 294.84 | 293.76 |

Smoke timings are directional and may vary on shared runners. Full native/parity and packaged Windows checks are not established by this comparison.
