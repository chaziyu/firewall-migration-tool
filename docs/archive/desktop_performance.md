# Desktop Performance and Reliability Baseline

Baseline audited on 2026-12-12 from `main` at `f1f3d38` before feature edits.

## Existing controls

- The native C++ launcher embeds WebView2 and starts the Flask backend on a dynamically assigned `127.0.0.1` port.
- A per-launch 256-bit token is attached to WebView2 requests and required by the packaged desktop backend.
- WebView2 navigation is restricted to the backend origin. DevTools, browser shortcuts, password autofill, zoom, and default context menus are disabled.
- Native bridge methods are explicitly dispatched and source-checked against the active backend origin. Update checks and downloads run on one dedicated worker; file dialogs, Base64 decoding, and writes run in the bridge message handler.
- The backend has bounded request concurrency and an `ApiShutdownGate`. The in-app updater waits up to 120 seconds for active requests before shutdown.
- The launcher assigns its backend to a Job Object with kill-on-close. It detects backend startup failure, but it does not restart an exited or unresponsive backend.
- The updater verifies a signed release manifest, installer SHA-256, Authenticode publisher, and strictly newer version before staging. Update recovery and rollback are present in the helper.
- The native task UI currently reports updater download progress and flashes the taskbar icon on completion. It does not expose a shared native task manager or taskbar progress states.
- Desktop export still serializes file contents as Base64 through JavaScript and the native bridge. Native update downloads already stream with WinHTTP.
- The Inno Setup script previously used `CloseApplications=force`; this change switches to `yes` so installation uses the normal Restart Manager shutdown path.
- This change rejects native bridge messages above the existing 100 MiB save limit plus JSON overhead, both before WebView2 posts them and before the launcher converts them to UTF-8. This bounds oversized messages but does not remove Base64 transfer overhead.

## Build and test baseline

- PyInstaller desktop installer: passed. MSVC compiled `main.cpp` and `update_helper.cpp`; six native Python extensions were staged; Inno Setup 6.7.3 produced `FirewallMigrationTool-Setup-0.0.15.exe`.
- Nuitka release installer: passed. MSVC compiled the selected Nuitka modules and native launcher/helper; 20 compiled `.pyd` extensions were verified in the hybrid package; Inno Setup produced the 0.0.15 installer.
- Focused desktop/update tests: `42 passed` across `tests/web/test_web_update_and_chat.py` and `tests/web/test_desktop_launcher.py`.
- Updated desktop installer policy compiled successfully with Inno Setup 6.7.3.
- Final focused suite: `48 passed` across the desktop installer config, signed release manifest, update, and desktop launcher tests. Ruff passed for the new installer config test.
- The packaged hybrid backend reported readiness and served its frontend root successfully. This did not exercise the native WebView2 launcher or installer-driven update flow.
- The repository initially contained only a 0.0.12 installer while `main` was 0.0.15. Build outputs are ignored local artifacts.

## Performance and recovery measurements

No before/after desktop workload measurements are recorded yet. The baseline executable was built, but cold/warm startup, bridge latency, import/export throughput, peak process-tree memory, UI responsiveness under load, backend recovery, and in-app update recovery still need packaged runtime scenarios. The ordinary PyInstaller package is available for those runs.

## Remaining acceptance work

- Exercise signature rejection, corrupt/interrupted downloads, rollback, restart, and per-user install against isolated packaged builds.
- Manually install over a running app and verify its normal shutdown path. An isolated installer execution was blocked by the tool after an initial harness path error; no install was performed.
- Validate the native WebView2 application and installer-driven update flow in PyInstaller and Nuitka packaged runtimes. The hybrid backend readiness smoke test does not cover these paths.
- Verify the all-users install path in an elevated test environment.
- Implement and validate authenticated binary export/import streaming, backend crash recovery, shared native task management, and taskbar progress/notifications.
- Repeat the performance workload on the same packaged build after implementation; do not infer gains from source changes alone.
