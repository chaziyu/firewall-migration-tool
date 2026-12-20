# Backend Architecture

## Layered Package Boundaries

- `web.py` and `web_api/`: HTTP Flask routes, request parsing, access control, error translation, and response serialization.
- `main.py`: CLI entry point delegating workflows to `application/`.
- `application/`: Workflow orchestration (`dependencies.py`, `source/`, `migration/`, `tsf/`, `simulators.py`, `portable_cli.py`, `sanitizer.py`, `collection/`). Application services must not import `web_support/` or Flask request globals.
- `vendors/`: Vendor-native parsers, extractors, models (`model/`), transforms (`transform/`), derived views (`derived`), maintenance evaluators (`maintenance.py`), policy lookup evaluators (`policy_lookup.py`), and source Excel/web reporting (`export/`, `web_report`).
- `analysis/`: Vendor-neutral analytical contracts, native IP/graph accelerators (`_ip_native`, `_reference_graph_native`), and dispatch (`traffic/`, `configuration/`, `objects/`, `security/`, `maintenance/`).
- `conversion/`: Pair-specific directional planners, design/approval facades, validation, and renderers across 14 directional migration pairs.
- `source_reporting/`: Presentation, Excel lifecycle/fast xlsx serialization, source report contracts/registry, and PM workbook export.
- `collection/`: Device acquisition collectors (Check Point, Cisco ASA, Cisco FTD, Juniper SRX).
- `sanitization/`: Secret redaction, configuration anonymization, and native scanner/redactor (`_sanitize_native`).
- `infrastructure/`: Session authorization store (`cache/session_store.py`) and shared immutable analysis cache (`cache/analysis_cache.py`).

- `extraction/`: Shared extraction contracts.
- `tsf/`: Technical support archive processing and diagnostics.
- `web_support/`: Web-specific request, download and server helpers.
- `native_runtime/`: Native extension loading and diagnostics.

## Native Extension Loading

- All production modules must load compiled C++17 extensions exclusively through `fwmigrate.native_runtime.load_extension()` rather than direct `import ..._native` or ad-hoc `try/except ImportError` fallbacks.
- `load_extension()` enforces `FWMIGRATE_NATIVE_MODE` (`auto`, `off`, `required`), optional per-feature toggles (`feature_enabled()`), and safe runtime diagnostics via `native_status()`.
- Native/Python fallback consumers keep pure-Python parity paths for `auto`/`off` modes and defer loading until first module import or explicit index/graph construction (avoiding eager native imports during `create_app()`).
- `scripts/build/build_native_exts.py` (`native_extension_modules()`) is the single authoritative inventory for all seven C++17 extensions (`_tsf_native`, `_fast_xlsx_native`, `_ip_native`, `_reference_graph_native`, `_sanitize_native`, `_fortigate_native`, `_juniper_native`); `scripts/build/build_nuitka_modules.py` (`NATIVE_EXTENSIONS`) and `scripts/build/verify_native_runtime.py` consume it directly without duplicating module lists.

## Python Packaging (`pyproject.toml`)

- Every Python package directory under `src/fwmigrate/` (including root `src/fwmigrate/`) must define a minimal `__init__.py` marker without eager imports, re-exports, or initialization side effects so `fwmigrate.__file__` resolves deterministically and implicit namespace discovery is unnecessary.
- Data-only directories under `src/fwmigrate/` (such as `analysis/maintenance/lifecycle_data/`) must not define `__init__.py`; generated build artifacts (`__pycache__/`, `*.egg-info/`) are excluded from package marker checks.
- `[tool.setuptools.packages.find]` sets `where = ["src"]`, `include = ["fwmigrate", "fwmigrate.*"]`, and `namespaces = false`, preventing `src/frontend/` assets or `node_modules` Python helpers (such as `flatted/python/flatted.py`) from entering wheels or source distributions.
- `[tool.setuptools.package-data]` bundles the offline lifecycle JSON catalogs at `fwmigrate/analysis/maintenance/lifecycle_data/*.json`.

## Import Conventions & Boundary Guards

- **Intra-domain imports**: Use relative imports within the same architectural domain (`fwmigrate.<domain>`). Same-domain nesting depth (such as `...contracts` or `...model`) is permitted.
- **Cross-domain imports**: Use absolute `fwmigrate.*` imports when crossing architectural domains.
- **Script imports**: Use absolute `scripts.*` imports between `scripts/` packages.
- **Frozen desktop exception**: `scripts/desktop_server.py` retains `try: from desktop_runtime ... except ImportError: from scripts.desktop_runtime ...` and its `startup_trace` fallback for PyInstaller bundle compatibility.
## Backend Consolidation Standards

See [backend refactor baseline](../baselines/backend_refactor.md) for evidence and audit commands.

- Keep the modular monolith, top-level packages and entry points. Do not add layers for symmetry.
- Vendor reference layout: model/, extraction/, transform/, relationships/, validation/, export/, web_report/ as needed. Keep cohesive small modules as files; preserve CLI, XML and API ingestion differences.
- Reporting packages expose their existing preview entry points from
  `web_report/__init__.py`. Builders dispatch to vendor-specific presentation
  sections. Extraction, derived views and Excel remain separate.
- Compare the synthetic C7 reporting baseline with
  `python -m scripts.benchmarks.reporting_parity --output <temporary-json> --compare scripts/benchmarks/baselines/c7_reporting.json`.
  The baseline uses the original reporting modules at `8c88b7c` with the
  Check Point backup changes present during the refactor. The two added Check
  Point presentation sections were also applied to the baseline module.
  Comparison preserves worksheet order, cell values, types and formulas.
  It normalizes export generation time and process-local object IDs only.
  Timings and Python allocation peaks are diagnostic measurements and depend
  on system load. They are excluded from semantic equality.
- Migration reference layout: pair-specific application/, design/, planning/, rendering/, target/, review/, models.py, options.py, planner.py and validation as needed. Do not create empty packages or force unlike semantics into common code.
- Use snake_case modules/functions, PascalCase classes, UPPER_CASE constants, canonical vendor IDs (fortigate, palo_alto, cisco_asa, cisco_ftd, juniper_srx, checkpoint), and avoid redundant parent prefixes. Preserve existing public API names until reviewed.
- Use responsibility prefixes: parse_ syntax; extract_ source state; resolve_ references; derive_ derived state; evaluate_ semantics; validate_ detection only; build_ views; plan_ migration; render_ target syntax; export_ files; collect_ acquisition; fetch_ remote; load_ local.
- Review physical module LOC above 600 (800 for complex modules), function LOC above 100, estimated cyclomatic complexity above 15 and package depth above 5 relative to fwmigrate/. Declarative schemas, catalogs, grammars and generated code can be exempt with rationale.
- Split by cohesive responsibility; avoid one-function packages, generic utility dumping grounds, forwarding wrappers and unnecessary abstractions. Share only proven equivalent behavior; preserve directional isolation.
- Preserve existing layer rules and absolute cross-domain imports. No new circular dependencies or forbidden imports. Existing architecture tests remain authoritative; review static cycle candidates manually.
- Run advisory Ruff I, N, C90, PLR0912, PLR0915 and B checks and the standard-library-only audit. Do not enable new repository-wide blocking checks before measuring debt.
- Preserve public contracts, source immutability, ordering/provenance, secret handling, native/Python parity, lazy imports, deferred paths and cache/index ownership. Benchmark comparable workloads before and after behavior-sensitive changes.
