# Development Guide

## Local Environment

- **Windows quickstart**: Run `Start Local.bat` to provision `.venv` with Python 3.14 via `uv`, build `src/frontend/dist/` if absent, and launch Flask locally.
- **Python checks**:
  - `.venv\Scripts\python.exe -m compileall -q src tests scripts`
  - `.venv\Scripts\python.exe -m ruff check src tests scripts`
  - `.venv\Scripts\python.exe -m pytest -q`
- **Frontend checks (`src/frontend/`)**:
  - `npm run lint`
  - `npm test`
  - `npm run build`

## Script Organization (`scripts/`)

- `scripts/build/`: Native C++ extension and Nuitka module compilation (`build_native_exts.py`, `build_nuitka_modules.py`, `verify_native_runtime.py`).
- `scripts/benchmarks/`: Startup, HTTP transport, Excel export, topology scaling, and semantic benchmarks.
- `scripts/audits/`: Vendor coverage audit utilities (`audit_fortigate_coverage.py`, `audit_juniper_coverage.py`).
- `scripts/release/`: Release manifest signing and key compatibility verification.
- `scripts/acceptance/`: Packaged installer A/B acceptance and Docker image smoke tests.
- `scripts/desktop_launcher.py`, `scripts/desktop_server.py`, `scripts/desktop_version.py`, `scripts/desktop_runtime/`, `scripts/native_launcher/`, `scripts/installer/`: Desktop runtime entry points and native packaging sources.
