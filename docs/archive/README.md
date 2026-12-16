# Historical Engineering Records

These records describe earlier commits and environments, not current architecture or CI. Retain original measurements and caveats. Use the [current testing guide](../development/testing.md) for verification.

- [Desktop performance and reliability](desktop_performance.md): includes unresolved packaged-runtime acceptance tasks; reassess these against the current desktop release procedure.
- [Juniper semantic performance](juniper_performance.md): historical synthetic workload measurements.
- [Object enhancement](object_enhancement.md): source-reporting regression snapshot.
- [Test consolidation](test_consolidation.md): removed tests and surviving coverage.
- [Test performance](test_performance.md): Phase T and S1.5.5 results. Historical workflow names and commands are retained as evidence.

## S1.5.5 backend architecture closeout

- **Deferred legacy inconsistencies**: `98` legacy cross-domain relative imports across `39` backend files (`vendors -> source_reporting`: 50, `vendors -> analysis`: 30, `analysis -> vendors`: 8, `source_reporting -> vendors`: 6, `conversion -> vendors`: 4) remain as stylistic debt only; all respect layer dependency direction rules and are left for incremental cleanup in later domain phases.

### Structural refinement

- Completed phases **S1.1–S1.5.5** (`secret_redaction`, `ip_match`, `lifecycle_data`, native extension ownership/centralized `load_extension()`/canonical manifest, scoped `pyproject.toml` discovery with `namespaces = false`, backend and script `__init__.py` markers, script invocation conventions, and architecture/packaging guards).
- Phases **S1.6** and **S1.7** (further domain-level contract/utility consolidations and incremental cleanup of the remaining `98` cross-domain relative imports) are **deferred** rather than completed and remain outside this stable architectural baseline.
