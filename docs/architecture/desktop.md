# Desktop Runtime Architecture

- Native Win32/WebView2 launcher (`scripts/native_launcher/`) starts the packaged local Flask server (`scripts/desktop_server.py` / `scripts/desktop_runtime/`) with loopback-only access (`FWMIGRATE_WEB_MODE=local`; internal Flask `WEB_MODE`).
- Legacy/development Python desktop host lives in `scripts/desktop_launcher.py`.
- Native C++17 updater (`scripts/native_launcher/update_helper.cpp`) verifies signed release manifests using RSA-3072 public keys (`scripts/release/`).
- Packaging builds:
  - Canonical hybrid Nuitka + PyInstaller bundle: `Build Desktop App.bat [fast|production|release]` (+ `scripts/build/build_nuitka_modules.py`)
  - Windows installer: `scripts/installer/FirewallMigrationTool.iss`
- Startup benchmark and trace utilities live in `scripts/benchmarks/benchmark_desktop_startup.py` and `scripts/startup_trace.py`.

See [desktop release procedure](../deployment/desktop_release.md) for build and signing details. Historical measurements and unresolved packaged-runtime acceptance work are recorded in [desktop performance](../archive/desktop_performance.md).
