# Current Limitations and Open Acceptance Items

This document tracks unresolved limitations, deferred work, and unverified acceptance items in the current system. Remove items once resolved and verified.

## Desktop Runtime and Packaging

- **Packaged WebView2 and installer update acceptance**: Verify signature rejection, corrupt/interrupted downloads, rollback, restart, per-user install, in-place upgrade over a running app (normal Restart Manager shutdown), and elevated all-users install against isolated PyInstaller and Nuitka packaged builds.
- **Backend crash recovery**: The native launcher kills the backend on launcher exit via Job Object, but does not restart an exited or unresponsive backend.
- **Native transfer streaming**: Desktop export still serializes file contents as Base64 through JavaScript and the native bridge (bounded to 100 MiB plus JSON overhead); authenticated binary export/import streaming is not implemented.
- **Native task management**: The native task UI currently reports updater download progress and flashes the taskbar icon on completion; it does not expose a shared native task manager or taskbar progress states.
- **Desktop performance workload**: Cold/warm startup, bridge latency, import/export throughput, peak process-tree memory, UI responsiveness under load, and recovery scenarios still require repeatable measurements on packaged builds.

## Experimental Browser Runtime

- **Platform verification**: Chromium is the automated browser gate. Safari on physical iPhone/iPad requires manual testing; the synthetic Chromium fixture does not establish iOS memory stability, all vendor-pair coverage, or production-configuration behavior.
- **Blocked capabilities**: Live device collection, active exposure probing, TSF, and native updates are intentionally blocked in the browser runtime.
- **No persistence or authentication**: Refresh starts a new Python runtime; customer payloads are not persisted for recovery, and there is no identity authentication.

## Backend Architecture

- **Structural debt**: Deferred cross-domain relative imports and inconsistent module/model naming across older vendor packages (for example, `transforms/` vs `transform/`, `model/source.py` vs `source_model.py`) remain for incremental cleanup.
- **Reporting parity comparator**: The synthetic C7 reporting comparator baseline (`scripts/benchmarks/baselines/c7_reporting.json`) covers historical reporting snapshots; run vendor-specific snapshot tests and `reporting_parity.py` for current native vs Python fallback parity.
- **Real-device and external validation**: Real-device migrations and live-device acceptance are outside automated offline CI; verify exported target configurations before production activation.

## Vendor Semantics

- **Unverified vendor versions and syntax**: Only versions and selectors explicitly cited in [technical references](references/README.md) are authoritative. Unknown or unverified syntax is preserved as raw evidence and must not be inferred as supported.
