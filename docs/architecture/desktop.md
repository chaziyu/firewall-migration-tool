# Desktop Runtime Architecture

- Native Win32/WebView2 launcher (`scripts/native_launcher/`) starts the packaged local Flask server (`scripts/desktop_server.py` / `scripts/desktop_runtime/`) with loopback-only access (`FWMIGRATE_WEB_MODE=local`; internal Flask `WEB_MODE`).
- Shared server startup, preferences, file stores, streaming and middleware live
  in `scripts/desktop_runtime/`. The native launcher uses `scripts/desktop_server.py`.
- Native C++17 updater (`scripts/native_launcher/update_helper.cpp`) verifies signed release manifests using RSA-3072 public keys (`scripts/release/`).
- During rollback, the updater retries removal of the failed installation for up to five seconds on sharing violations, access denial or a nonempty directory. A persistent failure stops restoration before copying the backup.
- Packaging builds:
  - Canonical hybrid Nuitka + PyInstaller bundle: `scripts/build/desktop.ps1 -Mode <fast|production|release>` (+ `scripts/build/build_nuitka_modules.py`)
  - Windows installer: `scripts/installer/FirewallMigrationTool.iss`
- Startup benchmark and trace utilities live in `scripts/benchmarks/benchmark_desktop_startup.py` and `scripts/startup_trace.py`.

See [desktop release procedure](../deployment/desktop_release.md) for build and signing details. Historical measurements and unresolved packaged-runtime acceptance work are recorded in [desktop performance](../archive/desktop_performance.md).

## Native desktop acceptance

- The native launcher owns the window, WebView2, dialogs and startup display.
  The main window is shown and painted before backend startup.
- The shared Python server and `scripts/desktop_runtime/` retain readiness,
  preferences, token stores and streaming.
- `scripts/native_launcher/webview/` exposes `window.pywebview.api` and
  `pywebviewready`. Frontend `PyWebViewApi` types retain this bridge contract.
- `scripts/acceptance/run_native_manifest_acceptance.py` exercises isolated
  native dialogs, transfers, window geometry, WebView settings and signed updates.
- `scripts/acceptance/desktop_smoke.py` checks installed startup, native module
  loading, synthetic preview and Excel export, token rejection, and shutdown.
- The hybrid Nuitka and PyInstaller packaging strategy remains unchanged.

## Desktop dependency audit

- The former Python GUI and its dedicated tests were removed after native
  acceptance. No tracked build dependency on the Python pywebview package was found.
- Shared runtime imports remain in `scripts/desktop_server.py` and
  `scripts/desktop_runtime/`.
- Native bridge names remain in `scripts/native_launcher/webview/` and the
  frontend desktop bridge and its tests.
- Architecture and tooling tests guard the server entry point and desktop boundaries.
  Historical performance records remain under `docs/archive/`.
