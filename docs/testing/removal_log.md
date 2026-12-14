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
