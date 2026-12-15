# Backend Architecture

## Layered Package Boundaries

- `web.py` and `web_api/`: HTTP Flask routes, request parsing, access control, error translation, and response serialization.
- `main.py`: CLI entry point delegating workflows to `application/`.
- `application/`: Workflow orchestration (`dependencies.py`, `source/`, `migration/`, `tsf/`, `simulators.py`, `portable_cli.py`, `sanitization.py`, `live_collection.py`). Application services must not import `web_support/` or Flask request globals.
- `vendors/`: Vendor-native parsers, extractors, models (`model/`), transforms (`transform/` / `transforms/`), derived views (`derived`), maintenance evaluators (`maintenance.py`), policy lookup evaluators (`policy_lookup.py`), and source Excel/web reporting (`export/`, `web_report`).
- `analysis/`: Vendor-neutral analytical contracts, native IP/graph accelerators (`_ip_native`, `_reference_graph_native`), and dispatch (`traffic/`, `configuration/`, `objects/`, `security/`, `maintenance/`).
- `conversion/`: Pair-specific directional planners, design/approval facades, validation, and renderers across 14 directional migration pairs.
- `source_reporting/`: Presentation, Excel lifecycle/fast xlsx serialization, source report contracts/registry, and PM workbook export.
- `collection/`: Device acquisition collectors (Check Point, Cisco ASA, Cisco FTD, Juniper SRX).
- `sanitization/`: Secret redaction, configuration anonymization, and native scanner/redactor (`_sanitize_native`).
- `infrastructure/`: Session authorization store (`cache/session_store.py`) and shared immutable analysis cache (`cache/analysis_cache.py`).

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
- **Frozen desktop exception**: `scripts/desktop_launcher.py` and `scripts/desktop_server.py` retain `try: from desktop_runtime ... except ImportError: from scripts.desktop_runtime ...` (and `startup_trace` in `desktop_server.py`) for PyInstaller bundle compatibility.
- **Deferred legacy inconsistencies**: `98` legacy cross-domain relative imports across `39` backend files (`vendors -> source_reporting`: 50, `vendors -> analysis`: 30, `analysis -> vendors`: 8, `source_reporting -> vendors`: 6, `conversion -> vendors`: 4) remain as stylistic debt only; all respect layer dependency direction rules and are left for incremental cleanup in later domain phases.

## Structural Refinement Baseline (S1.5.5 Closeout)

- Completed phases **S1.1–S1.5.5** (`secret_redaction`, `ip_match`, `lifecycle_data`, native extension ownership/centralized `load_extension()`/canonical manifest, scoped `pyproject.toml` discovery with `namespaces = false`, backend and script `__init__.py` markers, script invocation conventions, and architecture/packaging guards).
- Phases **S1.6** and **S1.7** (further domain-level contract/utility consolidations and incremental cleanup of the remaining `98` cross-domain relative imports) are **deferred** rather than completed and remain outside this stable architectural baseline.
