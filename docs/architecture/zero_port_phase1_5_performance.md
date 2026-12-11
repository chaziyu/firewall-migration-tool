# Zero-Port Phase 1–5 implementation and installed-payload acceptance

Date: 2026-12-11 (Asia/Kuala_Lumpur).

## Result

- Desktop remains Zero-Port. Browser mode retains HTTP.
- GPT-6 Luna with high reasoning implemented the backend, frontend and native bridge changes. The primary agent reviewed, corrected integration issues and ran acceptance checks.
- Installed desktop operation times and memory improved. Startup stayed approximately unchanged. This is still a WebView2/React interface with a Python application core.
- The implementation does not change vendor configuration semantics or migration pair implementations.

## Phase 1: Repeatable installed-payload measurement

- Added `scripts/benchmark_desktop_ipc.py`.
- The before payload was copied from the existing installed 0.0.12 application. Its launcher and backend hashes matched the original installer staging directory.
- The after payload was installed from the rebuilt 0.0.12 Setup into a separate directory. Setup returned 0; its log confirms success and no Windows restart requirement.
- Testing did not replace or stop the user's running installation. The application's uninstall registration was restored after the isolated installations.
- Each measured copy changes only the equal-length single-instance mutex name and adds a frontend probe. The production package contains no probe or debugging endpoint.
- The probe loads synthetic input after the usable intake appears. Its input payload does not block initial HTML parsing.
- The first preview uses the real React file input, application API client, native bridge and packaged Python backend. Report section navigation also uses the real UI.
- Where Used, repeated preview and export measurements traverse WebView/native/Python IPC. Their timings exclude panel rendering and native dialog interaction.
- A separate manual native-dialog check covers file tokens and artifact-token saving.

## Phase 2: Startup and readiness

- `scripts/native_launcher/main.cpp` maps and navigates the local frontend independently of Python readiness.
- The native launcher caches its handshake. The frontend obtains that result through `backend_ready()` rather than making another Python handshake request.
- `src/frontend/src/DesktopStartupGate.tsx` provides initialization/error states and prevents backend-dependent UI from mounting before IPC activation.
- `src/frontend/src/main.tsx` installs a blocking desktop transport before mounting React. Failed desktop activation cannot fall back to HTTP.
- The final version retains a static App import. An initial lazy App split added a measured startup delay and was removed.
- The existing `app_rendered` notification still comes from the actual App mount. It was not moved to a placeholder to improve the startup number.

## Phase 3: Asynchronous IPC completion

- `src/fwmigrate/ipc/protocol.py` supports deferred responses while retaining synchronous dispatch compatibility.
- `scripts/desktop_ipc.py` exposes `task.run` and advertises `desktop.task_run.v1`.
- `src/fwmigrate/runtime/tasks.py` bounds running/queued work, settles each request once, handles timeout/cancellation and discards late results.
- Task IDs remain reserved until the underlying Future finishes. Cancellation and timer callbacks bind to task identity so stale callbacks cannot settle a reused ID.
- Current desktop requests use completion responses instead of 100 ms polling. Legacy task APIs remain available.
- Update checks and preview-section construction also run through background tasks. A deterministic test verifies that a blocked update check does not block handshake/capability responses.
- Running Python threads are not forcibly terminated. Cancellation discards their result and retains their capacity slot until the actual work finishes.

## Phase 4: Fewer conversions and less UI-thread work

- Native pipe writes use a bounded worker queue instead of synchronous writes on the window thread.
- The stdout worker validates the IPC envelope and keeps generic response JSON intact.
- Generic responses use `PostWebMessageAsJson`. They no longer use per-response `ExecuteScript` or a second full native JSON parse/serialization.
- The full parsed JSON tree is destroyed on the worker. The window thread receives raw JSON and compact file/save metadata.
- `src/frontend/src/api/transports/contracts.ts`, `ipc.ts` and `client.ts` add typed JSON transport results. Existing JSON consumers receive the object without JSON stringify/Response/json round trips.
- Existing raw Response callers and binary/artifact downloads remain compatible. IPC error codes remain available, including source-expired status 410 and update-error status 503.

## Phase 5: Cached analysis and on-demand report data

- Digest-backed Where Used and exposure operations receive cached `RequestSource` analysis directly. They no longer unseal and sanitize the full source again merely to locate that analysis.
- IPC now advertises deferred address/source-inventory counts consistently. Previously the initial arrays were empty without the deferred counts needed to load them.
- Restorable FortiGate sources defer policy rows until policy navigation or a simulator requires them. Initial summary counts remain intact.
- IPC deferred sections load on demand. Browser background prefetch behavior remains unchanged.
- HTTP and IPC policy-section reads share `application/source_preview.py` and return the same policy rows as the full preview.
- `source.restore` revalidates retained source evidence and its digest before retrying a deferred section after cache expiry.
- Sanitized source text is retained for sources up to 2 MiB and for Cisco ASA compatibility. Larger digest-only sources retain eager policy rows to avoid introducing a new unavailable-policy regression after restart.
- Async results are released after delivery. Session reset drops completed legacy task results as well as existing session caches.
- Existing table virtualization remains in use; measured policy tables rendered 26 rows for a 2,000-rule workload.
- This phase uses section-level loading. It does not introduce a universal server-side paging/filter/sort protocol. Existing current-section display filtering/sorting remains intact to preserve its behavior.

## Measurement conditions

- Intel Core i7-8565U, 4 cores / 8 logical processors; Windows 11; Python 3.14.7; Node 26.13.1.
- Three fresh application launches per vendor/payload; fresh WebView profile per launch. OS disk caches were not flushed. These are not guaranteed cold-disk startup measurements.
- Before and after are both Zero-Port 0.0.12 payloads. This is not a comparison against a historical Flask-only installer.
- FortiGate: 466,235-byte generated source; 1,000 addresses, 500 groups, 500 services and 2,000 policies.
- PAN-OS: 688,334-byte generated source; 1,000 addresses and 2,000 policies.
- Startup/UI/export figures are medians of three runs. Query/repeated-preview figures are medians of 15 calls per payload/vendor.
- Memory is sampled at approximately 50 ms across the launcher, backend and WebView process tree. Reported peaks are medians of each run's sampled maximum, not guaranteed instantaneous peaks.
- Working-set sums can count shared pages more than once. Private bytes are reported separately; neither figure is Python tracemalloc memory.
- No real firewall configuration content or live appliance was used for these benchmarks.

## Installed startup check

| Metric | FortiGate before → after | PAN-OS before → after |
| --- | --- | --- |
| Process launch → actual App render notification | 2.751 → 2.837 s | 2.766 → 2.760 s |
| Navigation → usable intake | 2.171 → 2.181 s | 2.241 → 2.155 s |
| Navigation → first React shell | 2.092 → 2.069 s | 2.063 → 2.066 s |

Startup did not show a material improvement. The final static-import version removes the earlier extra chunk-loading delay, but WebView/frontend startup still dominates this workload.

## Installed operation-time check

| Operation | FortiGate before → after | PAN-OS before → after |
| --- | --- | --- |
| React upload → visible report | 2.320 → 1.630 s (-29.7%) | 4.715 → 3.613 s (-23.4%) |
| Where Used IPC round trip | 113.6 → 7.8 ms (-93.1%) | 112.3 → 11.1 ms (-90.1%) |
| Cached preview IPC round trip | 869.3 → 185.7 ms (-78.6%) | 2,819.6 → 1,940.8 ms (-31.2%) |
| Full Excel generation | 586.8 → 575.7 ms | 1,568.1 → 1,580.4 ms |
| Artifact save IPC round trip | 4.3 → 13.5 ms | 4.9 → 13.5 ms |
| First policy-section opening | 53.0 → 499.6 ms | 66.8 → 52.3 ms |

- Full Excel generation is approximately unchanged. The underlying exporters were not rewritten.
- Artifact saving adds about 9 ms of absolute IPC overhead in these small-file cases.
- FortiGate's first policy navigation is slower because its policy data is now fetched on demand. Subsequent visits use the loaded rows. This is an explicit tradeoff for smaller initial messages and lower retained memory.
- FortiGate preview response size decreased from 3,443,476 to 713,593 bytes (-79.3%).
- PAN-OS preview size remains approximately 11.05 MB. Its dominant top-level unresolved-reference evidence is not an exact duplicate of the canonical report section. It was preserved rather than dropped as an optimization.
- The old PAN-OS IPC preview did not advertise its deferred address rows. Therefore the Objects-opening timings are not treated as an equivalent-content before/after comparison.

## Installed memory check

| Process-tree sampled metric | FortiGate before → after | PAN-OS before → after |
| --- | --- | --- |
| Peak private bytes | 496.9 → 362.9 MiB (-27.0%) | 820.0 → 667.4 MiB (-18.6%) |
| Peak working-set sum | 746.2 → 614.2 MiB (-17.7%) | 1,050.3 → 909.8 MiB (-13.4%) |
| Idle private bytes | 225.7 → 214.4 MiB | 286.7 → 261.0 MiB |
| Private bytes after repeated operations | 426.6 → 358.1 MiB | 551.3 → 398.8 MiB |

## Functional and packaging checks

- Python full suite: **1,671 passed, 1 skipped, 21 subtests passed** in 208.46 seconds.
- `python -m compileall -q src tests scripts`: passed.
- `ruff check src tests scripts`: passed.
- Frontend `npm test`: **176 passed**, zero failures.
- Frontend `npm run lint` and `npm run build` (`tsc -b` plus Vite): passed.
- Native launcher: MSVC/WebView2 optimized compilation passed after the final native change.
- Packaged native verification: six compiled Python extensions verified.
- Setup build and isolated installation: passed. Installed launcher/backend files match their staged payload.
- Twelve measured runs checked their process trees for TCP listeners at completion: all zero. No WebView debugging port was enabled.
- Final packaged browser HTTP smoke: static frontend, six vendors and capabilities endpoint passed. A packaged HTTP synthetic-preview smoke also returned three expected policies.
- Native dialog smoke: selected the explicit generated fixture, observed its three-policy report, saved a FAST workbook through the actual native artifact-token Save As dialog and reopened the resulting 13-sheet workbook successfully. Its desktop process tree had zero TCP listeners.
- Full Excel parity: six workbooks per vendor reopened successfully. After excluding core document timestamps and normalizing only the cover's `Generated UTC` C10 cell, all ZIP parts matched: 269 FortiGate parts and 253 PAN-OS parts. Sheet counts stayed 131 and 123 respectively.

## Artifacts and repeat commands

- Final local Setup: `installer/FirewallMigrationTool-Setup-0.0.12.exe` (35,196,308 bytes).
- SHA256: `a7815b1f07a0a00e5ad10984196a9d5060585a4f3f534a3119e4ddb69ab721f0`; verified against `installer/SHA256SUMS.txt`.
- Original Setup retained at `.codex-tmp/zero-port-perf/before-setup-0.0.12.exe`.
- Original launcher SHA256: `32c0eb17816e3e9b1c8ac63a8853c4d2087e4b9a2342a620dbb7df2ff5220ca0`.
- Final production launcher SHA256: `de74dab7c5dfab926849ca242561a5c5e13c4419725534688de279a354ba6b47`.
- Final installed backend SHA256: `687fe28c0306779f06d10b5b947e5c16c0793aece9847e6e6192f8e06e216686`.
- Raw per-run data, summaries and normalized parity results: `.codex-tmp/zero-port-perf/comparison/` (`before-fg`, `before-pan`, `after-final-fg`, `after-final-pan`, and `comparison.json`). Earlier exploratory measurements in the same area are not used in the final tables.
- Build, installation, final pytest, browser and native-dialog proofs are retained under `.codex-tmp/zero-port-perf/`.

```powershell
.venv\Scripts\python.exe scripts\benchmark_desktop_ipc.py --payload <installed-app-directory> --output test_output\desktop-perf --label <unique-label> --vendor fortigate --repeat 3
.venv\Scripts\python.exe scripts\benchmark_desktop_ipc.py --payload <installed-app-directory> --output test_output\desktop-perf --label <another-label> --vendor palo_alto --repeat 3
```

## Limits

- Source-level tests and synthetic desktop measurements do not establish real-device collection compatibility or every production configuration's performance.
- Sources without retained text cannot be rehydrated after their analysis expires. The existing large-source limitation remains explicit.
- No Phase 6 native computation rewrite was attempted. No migration pairs, vendor parsing semantics or source evidence were removed to improve timings.
- The checkout remains uncommitted; nothing was pushed or published.
- Isolated payloads and benchmark outputs are retained for review. An attempted recursive cleanup of an old frontend staging directory was rejected by environment policy, so final packaging used a new staging directory instead.
