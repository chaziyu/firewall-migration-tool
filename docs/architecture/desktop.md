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


## Selective Nuitka compilation

The desktop module whitelist covers all six vendor families plus shared reporting,
object analysis and conversion computations. Existing C++ extensions remain
authoritative for their native kernels; third-party compilation remains disabled
by default. LTO remains off by default and can be evaluated with
`python scripts/build/build_nuitka_modules.py --build-root installer/lto-experiment --lto yes`
from the Windows build environment after native extension preparation. Keep
experimental outputs separate from production staging.

For performance acceptance, compare the previous and candidate packaged desktop
builds on the same machine, configuration fixtures and native extension settings.
Measure cold and warm startup, extraction, preview, Excel export, conversion,
peak working set and installer size. Use multiple sequential runs, report medians
and verify semantic/output parity. Existing source-mode benchmarks help identify
hotspots but do not by themselves measure the Nuitka-compiled desktop runtime.
Retain new target groups only if the affected workload improves meaningfully
(target at least 5% median improvement) without material regression elsewhere.
Run the desktop regression workflow for packaged acceptance; successful source
compilation alone is not evidence of binary compatibility or speedup.

## PA TSF direct reading

Desktop Read Config and configuration comparison pass local ZIP, TGZ and TAR.GZ selections to the launcher through WebView2. Auto Detect classifies the archive before registration. The native-only `/_desktop_open/register-tsf` route returns a short-lived, single-use TSF token. Only the authenticated same-origin `/api/tsf/open-local` endpoint can consume it. The background worker checks the selected file identity, reads a single read-only handle, and verifies the file again before indexing. Session cleanup owns extracted files only. Existing extraction limits, session ownership and comparison behavior apply.

Desktop ZIP sessions retain the original read-only handle. Opening scans paths, sizes and signature prefixes. Browsing the directory tree and searching names do not extract files. Preview, download, configuration comparison and diagnostics extract requested members and verify their full contents before use. A content search can read many members. Keep the source ZIP available and unchanged until closing the session. Cached files are trimmed toward 32 MiB when the last active request finishes. The extraction budget applies throughout. TGZ and TAR.GZ still extract sequentially.

Files without a native backing path and clients without the bridge use the existing multipart upload. A rejected registration or changed selection stops the read. Static Web keeps its browser mount.
