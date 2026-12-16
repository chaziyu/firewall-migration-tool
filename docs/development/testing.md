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
- Backend: domain-organized suites under `tests/`; use shared fixtures and prefer DI.
- Pytest markers: native, fallback, parity, integration, slow, packaging. See `pyproject.toml` for authoritative configuration.
- Frontend: Node tests under `src/frontend/tests/`, including design-system, transport, workspace and migration workflows.

## GitHub Actions

| Workflow | Scope |
| --- | --- |
| [CI](../../.github/workflows/ci.yml) | Lightweight Python compilation and TOML/JSON/YAML validation on main pushes and PRs; ignores pure documentation changes. |
| [Regression](../../.github/workflows/regression.yml) | Manual scoped backend, native parity, fallback, frontend, desktop, Docker and performance verification. |
| [Build Docker](../../.github/workflows/build-docker.yml) | Path-filtered Docker build and smoke/publish workflow. |
| [Desktop Release](../../.github/workflows/release-desktop.yml) | Manual release checks, Windows build and publication. |
| [Documentation](../../.github/workflows/documentation.yml) | Lightweight Markdown path/link checks, no backend build. |

Workflow YAML is authoritative; historical CI descriptions are not current policy.

## Baselines and benchmarks

- [Active backend baseline](../baselines/backend_refactor.md) contains advisory static checks and benchmark commands.
- Reuse `scripts/benchmarks/` for E2E, Excel, desktop startup and HTTP measurements.
- Compare identical workload, native mode, machine and build settings; report only executed results.
- [Historical records](../archive/README.md) retain test removals and previous performance results.

## UI and cache regression scenarios

- Cache lifecycle: cold load, warm hit, derived admission and eviction, core retention, concurrent loads, session reset, sealed source ownership and full/deferred preview parity.
- Reuse `python -m scripts.benchmarks.benchmark_cache_lifecycle --help` and `python -m scripts.benchmarks.run_performance_benchmark --help`. The latter has quick, validation, lifecycle and pipeline scopes; inspect its pinned comparison baseline before interpreting A/B results.
- Frontend: fixed table geometry and fast scrolling at large row counts, fractional zoom, inspector dismissal and resize, reduced motion, keyboard focus and Browser/WebView2 parity. Follow [STYLE_GUIDE.md](../../src/frontend/STYLE_GUIDE.md) for acceptance scenarios.
