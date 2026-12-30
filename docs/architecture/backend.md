# Backend Architecture

## Layered Package Boundaries

- `web.py` and `web_api/`: HTTP Flask routes, request parsing, access control, error translation, and response serialization.
- `main.py`: CLI entry point delegating workflows to `application/`.
- `application/`: Workflow orchestration (`dependencies.py`, `source/`, `migration/`, `tsf/`, `simulators.py`, `portable_cli.py`, `sanitizer.py`, `collection/`). Application services must not import `web_support/` or Flask request globals.
- `vendors/`: Vendor-native parsers, extractors, models (`model/`), transforms (`transform/`), derived views (`derived`), maintenance evaluators (`maintenance.py`), policy lookup evaluators (`policy_lookup.py`), and source Excel/web reporting (`export/`, `web_report`).
- `analysis/`: Vendor-neutral analytical contracts, native IP/graph accelerators (`_ip_native`, `_reference_graph_native`), and dispatch (`traffic/`, `configuration/`, `objects/`, `security/`, `maintenance/`).
- `conversion/`: Pair-specific directional planners, mapping resolution, validation and renderers across six directional migration pairs.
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
- `load_extension()` requires compiled native/WASM extensions (raising explicit `ImportError` when unavailable, preserving lazy WASM deferral via `_PENDING` / `_FAILED`) and exposes safe runtime diagnostics via `native_status()`.
- Desktop, Local, and LAN deployments require all eight compiled C++17 extensions; Static Web requires the corresponding WASM packages with no silent Python fallback.
- Narrow Python handlers remain only for specific inputs outside the native kernels' scope: non-ASCII secret redaction (`sanitization/secret_redaction.py`), large/Unicode Check Point fwset tokenization (`collection/checkpoint/backup_fwset.py`), and non-ASCII case-insensitive TSF search (`tsf/file_preview.py`, `tsf/indexer.py`).
- `scripts/build/build_native_exts.py` (`native_extension_modules()`) is the single authoritative inventory for all eight C++17 extensions (`_tsf_native`, `_fast_xlsx_native`, `_ip_native`, `_reference_graph_native`, `_sanitize_native`, `_fortigate_native`, `_juniper_native`, `_checkpoint_native`); `scripts/build/build_nuitka_modules.py` (`NATIVE_EXTENSIONS`) and `scripts/build/verify_native_runtime.py` consume it directly without duplicating module lists.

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
## TSF diagnostic log analysis

Session-file analysis recognizes named PAN-OS system, config, GlobalProtect and
alarm CLI tables when their headers match supported layouts. System severity
comes from the Severity column. GlobalProtect continuation lines retain their
source line range. Alarm tables may contain only a header. Unsupported headers
fall back to generic line analysis with a coverage warning.

Event search preserves keyword matching. Its default system query also includes
rows with explicit high or critical severity. Recognized system columns provide
verified levels. Generic text matches provide hints, and other levels remain unknown.

The event search API accepts optional `from_ts`, `to_ts` and `levels` filters.
Time bounds use the source clock and are inclusive. Unknown timestamps are excluded
when either bound is set. Omitted or null levels include all levels, while an empty
list selects no events. Filters apply before the 1,000-match limit. Search reports
the stop reason, scanned bytes, skipped files and oversized lines. The scan is
bounded to 256 MiB. Event text and context use best-effort credential masking.

Session-file analysis reads up to 32 MiB and 500,000 physical lines and retains
at most 50,000 matching events. Optional start and end times are inclusive and
use the source clock without an assumed timezone. Events with unknown timestamps
are excluded when either boundary is set. Coverage reports the scanned prefix,
observed timestamps, excluded events and reasons for partial results. The
timeline and original evidence can open the source line in Explorer.

Standalone uploads and bundles retain their existing scan behavior. Credential
masking is best effort. Review evidence before sharing exports.

## TSF operational snapshots

Health Check reads captured `show interface all`, `show interface management`,
`show routing route`, `show vpn ike-sa`, `show vpn ipsec-sa` and
`show vpn flow` sections from indexed `techsupport*` files during the existing
bounded health scan. It recognizes explicit table headers and management fields
from the observed PAN-OS 11.1 format. Other layouts remain available in File
Explorer through the captured command link.

Each row retains its source file, line and capture number. Route rows retain the
virtual router when the source names it. The parser keeps repeated captures
separate and returns up to 200 rows per table and 20 command links per table.
The UI and health reports disclose omitted rows and lines that could not be
parsed under recognized headers. CSV downloads contain the displayed table.

These are offline observations. They do not establish current tunnel health,
forwarding behavior or configuration equivalence. The parser returns only
recognized fields and does not modify source configuration or migration plans.
See the [PAN-OS 11.1 operational command hierarchy](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-1-cli-ops-command-hierarchy)
and [VPN troubleshooting guide](https://docs.paloaltonetworks.com/network-security/ipsec-vpn/administration/troubleshooting/troubleshooting-site-to-site-vpn-issues-using-cli)
for command context.

## TSF configuration and TAC reports

`application/tsf/configuration.py` opens explicitly selected running configurations through the shared source intake and preview services. Both archive sessions are authorized before comparison. Typed fields retain scope and duplicate ambiguity. Archived serial evidence can establish a matching device identity. Merge snapshots and credentials are excluded.

`tsf/tac_report.py` verifies selected evidence against indexed session files under bounded scan limits. The existing health export renderers also accept structured report sections for TAC exports. The routes own session authorization and artifact delivery. The limits and verification are documented in `docs/development/tsf_investigation.md`.

## Backend Consolidation Standards

Run `python -m scripts.audits.audit_backend_structure` and `python -m pytest tests/tooling/test_audit_backend_structure.py tests/architecture -q` for structural checks; use `scripts/benchmarks/` for comparable performance measurements.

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
  `reporting_parity.py` now covers all six vendors (including FortiGate) for
  native (`auto`) vs Python (`off`) parity checks.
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


### FortiGate source scope

See [FortiGate architecture](vendors/fortigate.md) for domain ownership, source scope, extraction, relationships, and transformation boundaries.

FortiGate extraction retains lexical scope, native edit keys and parent context alongside the existing compatibility fields. A globally defined interface has VDOM ownership only when its configuration explicitly assigns a VDOM. Unknown and global scope are distinct from the root VDOM.

Reference lookup uses the object kind and established VDOM. Duplicate candidates and unknown ownership remain unresolved. Typed inventory matches use the native section path, scope, object name and parent identities. Internal collection snapshots retain sanitized source evidence and reconstruct the model by parsing it again.
