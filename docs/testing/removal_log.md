# Phase T Test Removal & Consolidation Log

This log records every deleted or merged test file/case during Phase T and identifies the authoritative surviving test(s) that preserve equivalent verification.

## T4 — Verified Duplicate & Micro-File Removals

| Removed Test / File | Replacement / Surviving Test | Rationale |
| --- | --- | --- |
| `tests/architecture/test_application_boundaries.py::test_migration_pairs_do_not_import_unrelated_pair_internals` | `tests/architecture/test_import_boundaries.py::test_directional_pair_implementations_do_not_import_other_pairs` (moved to `tests/architecture/test_conversion_boundaries.py` in T7) | Exact duplicate AST scan over `src/fwmigrate/conversion/*_to_*` verifying cross-pair import isolation. |
| `tests/vendors/palo_alto/test_source_reporting.py::test_reporter_returns_native_opaque_result_and_all_reporting_layers` | `tests/vendors/palo_alto/test_source_report.py::test_palo_alto_reporter_keeps_source_result_native_and_scope_aware` & `test_excel_export.py` | Every assertion (`source_format == "xml"`, no `canonical_ir`, `build_preview["vendor"] == "palo_alto"`, `"Summary"` sheet in `export_excel`) is verified in `test_source_report.py`. |
| `tests/web/test_web_checkpoint_to_fortigate.py` & `tests/web/test_web_checkpoint_to_palo_alto.py` (6 unparameterized tests across 2 files) | `tests/web/test_web_checkpoint_pairs.py` (3 `@pytest.mark.parametrize` tests × 2 pairs = 6 cases) | Identical Check Point bundle/workflow/tamper/partial-collection HTTP contract scenarios merged with `cp_sample_bundle_text()` and `local_client`. |
| `tests/test_benchmark_metrics.py::test_benchmark_peak_rss_is_available` | `tests/scripts/test_benchmark_excel_exports.py::test_benchmark_peak_rss_is_available` (moved to `tests/tooling/` in T6) | Single 5-line test testing `scripts.benchmarks.benchmark_excel_exports.peak_rss_bytes`; co-located with benchmark suite. |

## Phase T5 Verified Duplicate Removals

| Removed Test / Module | Surviving Authoritative Replacement | Rationale |
|---|---|---|
| `tests/vendors/palo_alto/test_nat_semantics.py::test_nat_translation_variants_remain_explicit` | `tests/vendors/palo_alto/test_nat.py::test_nat_translation_variants_are_extracted_from_source` | Exact subset checking the same two fields (`static-twice-rule` bi_directional and `disabled-no-translation` source_translation) on the same `nat_pipeline_conformance.xml` fixture. |

## S1.1 — Compatibility Shim Removal

| Removed Module | Authoritative Canonical Module | Guard / Verification |
|---|---|---|
| `src/fwmigrate/extraction/sanitize.py` | `src/fwmigrate/sanitization/secret_redaction.py` | Migrated 64 consumer files (`src/`, `tests/`, `scripts/`), fixed `monkeypatch` target in `tests/vendors/fortigate/test_fortilink_topology.py`, and added `fwmigrate.extraction.sanitize` to `retired_paths` / `retired_modules` in `tests/architecture/test_dependencies.py`. |

## S1.2 — Compatibility Shim Removal

| Removed Module | Authoritative Canonical Module | Guard / Verification |
|---|---|---|
| `src/fwmigrate/source_reporting/ip_match.py` | `src/fwmigrate/analysis/objects/ip_match.py` | Migrated 13 consumer files (`src/`, `tests/`), fixed `monkeypatch` target in `tests/vendors/fortigate/test_fortilink_topology.py`, and added `fwmigrate.source_reporting.ip_match` to `retired_paths` / `retired_modules` in `tests/architecture/test_dependencies.py`. |

## S1.3 — Lifecycle Data & Re-export Consolidation

| Removed Path / Re-export | Authoritative Canonical Owner | Guard / Verification |
|---|---|---|
| `src/fwmigrate/source_reporting/lifecycle_data/` (directory) and evaluation re-exports in `src/fwmigrate/source_reporting/lifecycle.py` | `src/fwmigrate/analysis/maintenance/lifecycle_data/` and `src/fwmigrate/analysis/maintenance/lifecycle.py` | Relocated all 4 authoritative JSON catalogs with verified SHA-256 parity, updated `pyproject.toml` and `docker_image_smoke.py`, migrated 8 mixed consumers (`src/`, `tests/`), retained presentation builders in `source_reporting/lifecycle.py`, and added `test_lifecycle_data_is_owned_by_analysis_and_reporting_does_not_reexport_evaluation` in `tests/architecture/test_reporting_boundaries.py`. |

## S1.4.1 — Native Extension Relocation (`_sanitize_native`)

| Relocated / Retired Artifact | Canonical Owner | Guard / Verification |
|---|---|---|
| `src/fwmigrate/extraction/_sanitize_native.cpp` and `fwmigrate.extraction._sanitize_native` | `src/fwmigrate/sanitization/_sanitize_native.cpp` (`fwmigrate.sanitization._sanitize_native`) | Relocated C++ source with identical SHA-256, updated loaders/manifests (`secret_redaction.py`, `config_anonymizer.py`, `build_native_exts.py`, `build_nuitka_modules.py`, `verify_native_runtime.py`, `test_native_common_exts.py`), recompiled `.pyd` in `sanitization/`, cleared stale binaries, and added retirement guards in `tests/architecture/test_dependencies.py`. |

## S1.4.2 — Native Extension Relocation (`_ip_native`)

| Relocated / Retired Artifact | Canonical Owner | Guard / Verification |
|---|---|---|
| `src/fwmigrate/source_reporting/_ip_native.cpp` and `fwmigrate.source_reporting._ip_native` | `src/fwmigrate/analysis/objects/_ip_native.cpp` (`fwmigrate.analysis.objects._ip_native`) | Relocated C++ source with identical SHA-256, updated loaders/consumers/manifests (`ip_match.py`, `ip_index.py`, ASA `address_space.py`, `build_native_exts.py`, `build_nuitka_modules.py`, `verify_native_runtime.py`, `test_native_common_exts.py`), recompiled `.pyd` in `analysis/objects/`, cleared stale binaries, and added retirement guards in `tests/architecture/test_dependencies.py`. |

## S1.4.3–S1.5.5 — Native Loading, Manifests, Package Structure & Closeout

| Removed / Retired Mechanism | Canonical Replacement / Guard | Status |
|---|---|---|
| Ad-hoc `try/except ImportError` native imports in `config_anonymizer.py` & ASA `address_space.py`; duplicated 6-item `NATIVE_EXTENSIONS` list in `build_nuitka_modules.py` | `fwmigrate.native_runtime.load_extension()` and `scripts/build/build_native_exts.py:native_extension_modules()` (all 7 extensions); guarded in `tests/architecture/test_dependencies.py` & `tests/tooling/test_build_native_exts.py` | Completed (S1.4.3–S1.4.4) |
| Implicit `src/` namespace discovery (`frontend.node_modules.*`); missing `__init__.py` markers in 10 backend dirs + `scripts/` + `scripts/browser/`; `if __package__:` fallback in `benchmark_excel_exports.py` | `[tool.setuptools.packages.find]` (`where = ["src"]`, `include = ["fwmigrate", "fwmigrate.*"]`, `namespaces = false`); minimal `__init__.py` markers; absolute `scripts.*` imports + `ROOT` `sys.path` guard; guarded in `tests/tooling/test_python_packaging.py`, `tests/tooling/test_script_entrypoints.py`, and `tests/architecture/test_dependencies.py` | Completed (S1.5.1–S1.5.5) |
| Further structural phases (`S1.6`, `S1.7`, and remaining `98` cross-domain relative imports) | Deferred beyond the S1.5.5 structural refinement baseline | Deferred |
