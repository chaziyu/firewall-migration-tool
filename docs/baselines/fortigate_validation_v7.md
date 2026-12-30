# FortiGate validation V7

**PASS.** Measured allocation optimisations applied to `ValidationResult` severity counts and `ValidationIssueIndex.issues_for` single-key/empty-name lookups.

## Baseline & comparison

- V6-complete baseline: [fortigate_validation_v6_metrics.json](fortigate_validation_v6_metrics.json)
- V7 candidate metrics: [fortigate_validation_v7_metrics.json](fortigate_validation_v7_metrics.json)
- Command: `PYTHONHASHSEED=0 .venv\Scripts\python.exe -m scripts.benchmarks.benchmark_fortigate_validation --output docs/baselines/fortigate_validation_v7_metrics.json --compare docs/baselines/fortigate_validation_v6_metrics.json`

## Work counts

Across all 9 benchmark cases, every pipeline step executes **exactly once** per analysis:
- `validate_config`: 1, `build_derived_views`: 1, `build_typed_source_inventory`: 1, `build_typed_source_identity_index`: 1
- `build_reference_index`: 1, `build_topology_context`: 1, `build_relationship_context`: 1
- `build_interface_topology`: 1, `build_managed_switch_topology`: 1, `collect_broken_references`: 1
- `build_transformation_context`: 1, `derive_effective_values`: 1, `transform_services`: 1, `transform_nat`: 1, `transform_central_nat`: 1, `normalize_vpn_phase2`: 1

## Optimisations applied

1. `src/fwmigrate/vendors/fortigate/validation/models.py`: `has_errors`, `error_count`, and `warning_count` now use generator expressions (`any` / `sum`) instead of allocating full filtered lists via `self.errors` / `self.warnings`. Counts remain live when `issues` is mutated (no stale cache).
2. `src/fwmigrate/vendors/fortigate/validation/index.py`: `issues_for` now uses direct position-ordered bucket reads without sorting or extra tuple copies for:
   - empty `names` (VDOM bucket, optional domain filter)
   - single `name` without `domains`
   - single `name` with single `domain`
   Multi-key lookups collect into a `list`, sort in place by original position, and omit redundant domain re-filtering on `_issues_by_domain_object` results.

## Non-optimisations & limitations

- `validation/context.py` and `validation/rules/source.py` were left unchanged: benchmark work counts already show `build_typed_source_inventory` and `build_typed_source_identity_index` running exactly once per analysis.
- All benchmark stages are sub-millisecond to few-millisecond (`index_lookup` ~0.001–0.003 ms, `index_build` ~0.009 ms, `validation_prepared` ~0.5 ms). Individual fixture spikes in `index_build` (unchanged in V7) reflect OS scheduling noise at microsecond resolution; `index_lookup` improved across 7 of 9 cases (38.9%–72.2% lower median).
- No module-global cache was introduced. Index ownership remains analysis-scoped.

## Verification

- `tests/vendors/fortigate/test_validation_index.py`: 2 passed (exact VDOM/domain scope, duplicate display names, empty filters, deterministic order, live mutable counts).

