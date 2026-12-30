# Testing and Verification

## Local checks

Run from the repository root with the configured Python environment:

```sh
python -m compileall -q src tests scripts
ruff check src tests scripts
python -m pytest -q
python -m scripts.audits.audit_documentation
```

Frontend (from src/frontend): `npm ci`, `npm test`, `npm run lint`, `npm run typecheck`, `npm run build`.

TypeScript 7 provides project type checking, Oxlint provides native TypeScript and React lint checks, and esbuild transforms test modules through the shared module loader. Preserve the former recommended ESLint checks when changing `.oxlintrc.json`. Legacy octal syntax is rejected by strict module parsing; React Compiler `config` and `gating` rules are not applicable because automatic React compilation is not enabled. Do not install the legacy TypeScript API or bypass npm peer resolution.

## Test organization

- Architecture boundaries: three dependency guardrails in `tests/architecture/test_dependencies.py`, using `tests/support/architecture.py`. Structural conventions belong in documentation and code review; runtime contracts belong in domain suites.
- Backend: domain-organized suites under `tests/`; use shared fixtures and prefer DI. Shared runtime and safety tests are grouped by responsibility; reporting tests include diagnostics, Excel and identity presentation. Desktop has runtime and safety suites; tooling contains native loading and all-vendor processing smoke tests. Conversion tests cover scoped execution, mappings and export integrity. FortiGate Excel tests separate export profiles, source values, network evidence and cross-surface fidelity.
- Pytest markers: native, fallback, parity, integration, slow, packaging. See `pyproject.toml` for authoritative configuration.
- Frontend: Node tests under `src/frontend/tests/`, grouped by feature. Report tests separate overview, topology, inventory, deferred loading, navigation, table workflows and specialized panels. Conversion tests cover the shared workspace and API contracts. Shared synthetic fixtures stay in their feature directories. Use `npm test` to discover every `*.test.mjs` suite, or `node --test tests/features/report/reportTopology.test.mjs` for a focused check from `src/frontend`.

## GitHub Actions

| Workflow | Scope |
| --- | --- |
| [CI](../../.github/workflows/ci.yml) | Lightweight Python compilation and TOML/JSON/YAML validation on main pushes and PRs. |
| [Regression](../../.github/workflows/regression.yml) | Manual scoped backend (including documentation audit and runtime smoke checks), native parity, fallback (including FMC), frontend, desktop, release and performance verification. |
| [FTD Model Phase Gate](../../.github/workflows/ftd-model-phase-gate.yml) | Scoped Cisco FTD baseline, source-model, application, reporting and browser runtime acceptance for the FMC source-architecture branch. |
| [Build Static Web](../../.github/workflows/build-static-web.yml) | Static web build and browser acceptance on relevant pull requests; includes frontend lint and regression tests. |
| [Cloudflare](../../.github/workflows/cloudflare.yml) | Main-branch browser packaging, transport unit tests, review CSV component checks, Chromium smoke tests and gated static deployment. |

[Lifecycle catalog refresh](../../.github/workflows/refresh-lifecycle.yml) is dispatched daily by the Cloudflare scheduler or manually; validated catalog changes are committed directly to main and explicitly dispatch the Cloudflare deployment. Relevant pull requests retain lifecycle regression validation. Desktop publication is local via the [desktop release procedure](../deployment/desktop_release.md). Workflow YAML is authoritative; historical CI descriptions are not current policy.

### Browser-runtime verification

Follow the [browser runtime guide](../../browser-runtime/README.md) and use synthetic data only. The static web build gate exercises FortiGate preview, Excel export, automatic conversion, optional mapping overrides and native PAN-OS download using 12,000 synthetic address objects in Chromium. Validate actual results in workflow logs, not merely a queued run or successful packaging. Safari on physical iPhone/iPad is tested manually; the Chromium fixture does not establish iOS memory stability or complete vendor-pair or production-configuration coverage. Keep frontend regression and documentation checks separate from deployment success.

## Baselines and benchmarks

- Run `python -m scripts.audits.audit_backend_structure` and `python -m pytest tests/architecture -q` for structural checks.
- Reuse `scripts/benchmarks/` for E2E, Excel, desktop startup and HTTP measurements.
- Run `python scripts/benchmarks/benchmark_conversion_phases.py` for six-pair synthetic conversion timings, invocation counts, retained memory estimates and traced allocation peaks. Workspace switching is measured separately in browser acceptance. Timings depend on the host and tracing overhead.
- Compare identical workload, native mode, machine and build settings; report only executed results. Baseline JSON snapshots live under `scripts/benchmarks/baselines/`.

## UI and cache regression scenarios

- Cache lifecycle: cold load, warm hit, derived admission and eviction, core retention, concurrent loads, session reset, sealed source ownership and full/deferred preview parity.
- Reuse `python -m scripts.benchmarks.benchmark_cache_lifecycle --help` and `python -m scripts.benchmarks.run_performance_benchmark --help`. The latter has quick, validation, lifecycle and pipeline scopes; inspect its pinned comparison baseline before interpreting A/B results.
- Frontend: fixed table geometry and fast scrolling at large row counts, fractional zoom, inspector dismissal and resize, reduced motion, keyboard focus and Browser/WebView2 parity. Follow [STYLE_GUIDE.md](../../src/frontend/STYLE_GUIDE.md) for acceptance scenarios.

### Core tooling runtime checks

- `python -m pytest -q tests/tooling`: real native module imports, configuration upload/preview and readable Excel export. Build the native extensions first.
- Local HTTP startup/shutdown: `python -m pytest -q tests/web/test_runtime.py::test_local_server_serves_http11_on_ipv4_and_localhost`.
- Static Web: the build workflow verifies WASM wheels and runs the existing browser smoke with WASM enabled.
- Desktop: the manual desktop regression and local publishing smoke exercise the packaged application; the native desktop C++ harness remains unchanged.
- Release-only Python checks: `python -m pytest -q tests/release` (manual Regression scope `release` or `all`). Normal discovery excludes this directory; actual publisher signature and artifact verification remain mandatory.
- Benchmarks and audit scripts remain available on demand; internal build-script unit tests are no longer routine tooling coverage.
