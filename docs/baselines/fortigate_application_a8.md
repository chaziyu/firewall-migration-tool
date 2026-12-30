# FortiGate Application Layer Refactoring — A8 Performance & Parity Comparison

- **Artifacts:**
  - `docs/baselines/fortigate_application_a8_metrics.json`
  - `docs/baselines/fortigate_application_a8_snapshot.json`
  - Baseline: `docs/baselines/fortigate_application_a1_{metrics,snapshot}.json`

## Work Counts & Snapshot Parity

- **Stage call counts:** Exact match across all 9 fixtures (`cold`: `parse=1, extraction=1, derived_views=1, validation=1`; `warm_reuse_delta`: `0, 0, 0, 0`).
- **Snapshot semantic parity:** Exact match across all 9 fixtures for `source_digest`, `deferred_sections`, `summary_objects`, `summary_validation`, `addresses_page_total/sha256`, `policies_page_total/sha256`, `usage_total/sha256`, `duplicates_total/sha256`, `excel_fast_filename`, and `excel_full_filename`.
- Only `excel_fast_bytes` / `excel_full_bytes` differed by 1–5 bytes due to `.xlsx` zip timestamp metadata compression variance.

## Profiling Decision

- No redundant core builds, repeated report joins, or algorithmic regressions were introduced by A2–A7.
- Sub-millisecond delta swings in the raw `comparison` table (e.g., `0.005 ms` -> `0.014 ms` on empty fixtures) reflect host CPU scheduling variance rather than added work counts; the work-count invariants remain exact.
- Per A8 discipline ("if a proposed cache or abstraction provides no benefit or worsens retention, remove it and retain the simpler path"), no speculative caching layer was added.
