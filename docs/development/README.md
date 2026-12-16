# Development Guide

## Local Environment

- **Windows quickstart**: Run `Local Mode Web.bat` to provision `.venv` via `uv`, build the frontend only when missing/stale, and launch Flask on loopback. `Start Local.bat` is an alias. Both web launchers share runtime/frontend fingerprints; use `--rebuild` to force a frontend build. See [deployment](../deployment/README.md) for lab-only LAN restrictions.
- **Python checks**:
  - `.venv\Scripts\python.exe -m compileall -q src tests scripts`
  - `.venv\Scripts\python.exe -m ruff check src tests scripts`
  - `.venv\Scripts\python.exe -m pytest -q`
- **Frontend checks (`src/frontend/`)**:
  - `npm run lint`
  - `npm test`
  - `npm run build`

## Script Organization (`scripts/`)

- **Layout**:
  - `scripts/web/`: Shared runtime/frontend preparation and local/LAN launcher (`prepare_runtime.cmd`, `prepare_frontend.cmd`, `launch_web.py`).
  - `scripts/build/`: Native C++ extension and Nuitka module compilation (`build_native_exts.py`, `build_nuitka_modules.py`, `verify_native_runtime.py`).
  - `scripts/benchmarks/`: Startup, HTTP transport, Excel export, topology scaling, and semantic benchmarks (`benchmark_excel_exports.py`, `benchmark_fortigate_topology_scaling.py`, `benchmark_e2e.py`, `benchmark_juniper_semantics.py`, `benchmark_palo_alto_topology.py`, `benchmark_desktop_startup.py`, `benchmark_desktop_http.py`, `benchmark_cache_lifecycle.py`, `run_performance_benchmark.py`).
  - `scripts/audits/`: Vendor coverage, backend structure and documentation audit utilities (`audit_fortigate_coverage.py`, `audit_juniper_coverage.py`, `audit_backend_structure.py`, `audit_documentation.py`).
  - `scripts/browser/`: Playwright smoke and HTTP upload stress utilities (`migration_automation.py`, `migration_pair_destinations.py`, `migration_workflow.py`, `source_report.py`, `stress_upload.py`).
  - `scripts/release/`: Release manifest signing and key compatibility verification.
  - `scripts/acceptance/`: Packaged installer A/B acceptance and Docker image smoke tests.
  - `scripts/desktop_launcher.py`, `scripts/desktop_server.py`, `scripts/desktop_version.py`, `scripts/desktop_runtime/`, `scripts/native_launcher/`, `scripts/installer/`: Desktop runtime entry points and native packaging sources.
- **Invocation & Import Conventions**:
  - **Preferred module invocation** (from the repository root): `.venv\Scripts\python.exe -m scripts.<package>.<module>` (for example, `python -m scripts.benchmarks.benchmark_excel_exports --help` or `python -m scripts.audits.audit_juniper_coverage --help`).
  - **Supported direct-file execution**: `python scripts/<package>/<script>.py` remains supported for batch wrappers, CI workflows, Docker `Dockerfile`, and multi-process benchmark workers. Scripts with cross-script `scripts.*` dependencies guard `ROOT` on `sys.path` (`if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))`) and use absolute `scripts.*` imports.
  - **PyInstaller desktop entry points**: `scripts/desktop_launcher.py` and `scripts/desktop_server.py` retain `try: from desktop_runtime ... except ImportError: from scripts.desktop_runtime ...` (and `startup_trace` in `desktop_server.py`) so frozen PyInstaller bundles and repository execution both resolve `scripts/desktop_runtime/`.
  - **Wheel isolation**: `pyproject.toml` restricts wheel discovery to `src/` (`fwmigrate`, `fwmigrate.*`), keeping `scripts/` out of distribution wheels.

## Standards and verification

Follow [backend architecture](../architecture/backend.md), [frontend architecture](../architecture/frontend.md), the [frontend styling guide](../../src/frontend/STYLE_GUIDE.md), and [testing](testing.md).

## Local CI

`Run Local CI.bat` runs Windows-local checks with live output and a timestamped TXT report. Use `--scope quick`, `--scope full`, `--scope backend`, `--scope frontend`, `--scope native`, `--scope desktop`, `--scope docker`, `--scope performance` or `--scope all`. Full includes native-required backend, parity, fallback and frontend build; all adds desktop, Docker and the quick performance benchmark. Desktop requires MSVC, WebView2 and installer prerequisites; Docker requires a working Docker engine. Windows results do not replace Linux CI. The runner never publishes a release or pushes changes. The original quick benchmark is available at `scripts/benchmarks/Run Performance Benchmark.bat`.
