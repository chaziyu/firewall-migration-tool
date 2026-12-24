# Testing and Verification

## Local checks

Run from the repository root with the configured Python environment:

```sh
python -m compileall -q src tests scripts
ruff check src tests scripts
python -m pytest -q
python -m scripts.audits.audit_documentation
```

Frontend (from src/frontend): `npm test`, `npm run lint`, `npm run build`.

## Test organization

- Architecture boundaries: six domain suites in `tests/architecture/`, using `tests/support/architecture.py`.
- Backend: domain-organized suites under `tests/`; use shared fixtures and prefer DI. Source API tests separate preview, Excel, identity and security; migration design tests separate approval, interface and object contracts. FortiGate Excel tests separate export profiles, source values, network evidence and cross-surface fidelity.
- Pytest markers: native, fallback, parity, integration, slow, packaging. See `pyproject.toml` for authoritative configuration.
- Frontend: Node tests under `src/frontend/tests/`, grouped by feature. Report tests separate overview, topology, inventory, deferred loading, navigation, table workflows and specialized panels. Migration tests separate directional pair workflows, review/export contracts and approval/scope rules. Shared synthetic panel and migration fixtures stay in their feature directories. Use `npm test` to discover every `*.test.mjs` suite, or `node --test tests/features/report/reportTopology.test.mjs` for a focused check from `src/frontend`.

## GitHub Actions

| Workflow | Scope |
| --- | --- |
| [CI](../../.github/workflows/ci.yml) | Lightweight Python compilation and TOML/JSON/YAML validation on main pushes and PRs; ignores pure documentation changes. |
| [Regression](../../.github/workflows/regression.yml) | Manual scoped backend, native parity, fallback, frontend, desktop, Docker and performance verification. |
| [Build Docker](../../.github/workflows/build-docker.yml) | Path-filtered Docker build and smoke/publish workflow. |
| [Desktop Release](../../.github/workflows/release-desktop.yml) | Manual release checks, Windows build and publication. |
| [Documentation](../../.github/workflows/documentation.yml) | Lightweight Markdown path/link checks, no backend build. |
| [Experimental Pages](../../.github/workflows/pages.yml) | Feature-branch-only browser packaging, transport unit tests, review CSV component checks, Chromium/WebKit smoke tests and gated static deployment. |

Workflow YAML is authoritative; historical CI descriptions are not current policy.

### Browser-runtime verification

Follow the [browser runtime guide](../../browser-runtime/README.md) and use synthetic data only. The Pages gate exercises FortiGate preview, Excel export, migration preparation, generation and native PAN-OS download using 12,000 synthetic address objects in Chromium and Linux WebKit. Review CSV checks exercise filtered export and the planned/final download controls; the final browser download is conditional on available review rows. Browser tests verify that chat API routes return 403 and Ask AI displays only desktop/local hosting instructions without credential controls. Validate actual results in workflow logs, not merely a queued run or successful packaging. Linux WebKit is not a physical iOS memory test, and the fixture does not establish complete vendor-pair or production-configuration coverage. Keep frontend regression and documentation checks separate from deployment success.

## Baselines and benchmarks

- [Active backend baseline](../baselines/backend_refactor.md) contains advisory static checks and benchmark commands.
- Reuse `scripts/benchmarks/` for E2E, Excel, desktop startup and HTTP measurements.
- Compare identical workload, native mode, machine and build settings; report only executed results.
- [Historical records](../archive/README.md) retain test removals and previous performance results.

## UI and cache regression scenarios

- Cache lifecycle: cold load, warm hit, derived admission and eviction, core retention, concurrent loads, session reset, sealed source ownership and full/deferred preview parity.
- Reuse `python -m scripts.benchmarks.benchmark_cache_lifecycle --help` and `python -m scripts.benchmarks.run_performance_benchmark --help`. The latter has quick, validation, lifecycle and pipeline scopes; inspect its pinned comparison baseline before interpreting A/B results.
- Frontend: fixed table geometry and fast scrolling at large row counts, fractional zoom, inspector dismissal and resize, reduced motion, keyboard focus and Browser/WebView2 parity. Follow [STYLE_GUIDE.md](../../src/frontend/STYLE_GUIDE.md) for acceptance scenarios.
