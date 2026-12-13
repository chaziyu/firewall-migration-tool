# Desktop Startup Refinement — A–K Execution Record

Branch: `codex/desktop-startup-refinement`
Base / latest `origin/main` checked: `f1f3d38142ad7c97b5309e3c4ae7c8d94dc49bd7` (`v0.0.15`)
Worktree: `C:\Users\ziyu.cha-c\.codex\worktrees\desktop-startup-refinement\firewall-migration-tool`
Status: A–K source/build work and L–S offline work are documented; installed acceptance and measured performance are blocked by lack of an authorized isolated Windows environment.

## Preserved constraints and safety

- Retained native C++17/WebView2, authenticated dynamic-port Flask loopback HTTP, shared React/Vite, PyInstaller onedir, hybrid Nuitka and Inno Setup.
- No IPC rewrite, persistent background service, FastAPI, Electron, hosted-mode change, signing-key change, push, merge or release.
- WebView2 uses a per-run temporary profile. Persistent profile was rejected for this change because canary retention, crash recovery and installed performance gates were not run.
- Virtual Host Mapping was not implemented or enabled. Exact-origin auth, native token injection, CORS/preflight, Edge Local Network Access and supported Evergreen behavior have no installed evidence; authenticated same-origin HTTP is the fallback.
- No firewall configuration, API payload, credentials, session token or migration approval was added to persistent application storage.
- An authorized disposable Windows VM/test account was not available (`Get-VM` empty; Windows Sandbox unavailable). The installed app/session was not stopped, installed over, or used for acceptance. Do not infer installed acceptance from the successful builds below.

## Phase results

| Phase | Status | Work and evidence | Remaining gate / decision |
|---|---|---|---|
| A — Installed benchmark | PARTIAL | Added opt-in payload-free native QPC, Python `perf_counter_ns`, React milestones and serial installed-app harness. Harness records QPC correlation, build/runtime/machine identity, process-tree memory/CPU/I/O, launch/render/API/quit events, failures and serial samples. It distinguishes cold observation from 30 warm samples and requests the app's Full Quit command. Python and QPC clock correlation semantics checked against official docs. | No installed baseline/candidate samples: no authorized isolated environment. No p50/p95, peak-memory or startup-failure comparison is reported. Cold install/reboot/cache tests and trace-overhead measurement remain blocked. |
| B — WebView2 profile lifecycle | PARTIAL; persistent profile REJECTED for now | Temporary unique UDF remains default. Added BrowserProcessExited coordination before normal-shutdown cleanup; wait is bounded at 10s, timeout leaves the profile intact and logs the outcome. Compiled in both desktop pipelines. | Crash/forced-kill/corruption/disk-full/ACL/upgrade-retention canary tests and installed benefit measurement were not possible. A normal-exit cleanup path does not meet the privacy gate, so no persistent UDF candidate is shipped. |
| C — Frontend before Python bind | REJECTED / gated | Retained static-first authenticated HTTP. Existing `ICoreWebView2_3` SDK API and local-content semantics were checked against Microsoft docs. No mapping switch, token bridge expansion, broad CORS, browser-security bypass or LNA policy change was added. | Do not prototype full mapping without an isolated installed runtime for source/frame/navigation/auth/API tests. Preserve secure same-origin fallback. |
| D — Readiness and failure lifecycle | PARTIAL | One monotonic 30s frontend startup deadline; bounded capability requests and a maximum of four attempts for the idempotent readiness GET only. Capability readiness is separate from first successful feature API operation and native first paint. Exhaustion retains explicit retry/error UI. Native monitors backend process exit and fails closed, interrupting work and requiring relaunch. Temporary profile cleanup waits for WebView2 process exit. | No generation-aware restart/watchdog, renderer/browser crash recovery, two-restart budget or installed updater health acceptance. Automatic backend restart was not added without lifecycle/token/port invalidation and runtime tests. |
| E — Python startup | PARTIAL | Captured Python 3.14 import-time snapshots and raw desktop server profile. Static-first server binds while the complete Flask application initializes asynchronously. No feature imports were deferred: route/security registration must complete before serving and no frozen first-use measurements justify the trade-off. | No packaged import attribution or first-use preview/Excel/collection latency comparison. No import-only optimization is claimed. |
| F — React/Vite/cache | PARTIAL | Lazy feature CSS and shared cache policy retained. Hashed build assets are immutable; HTML/fonts/unversioned assets revalidate; sensitive APIs remain no-store. Current entry JS 129,082 bytes and entry CSS 46,509 bytes (175,591 combined), versus recorded pre-change 126,053 + 117,122 (243,175); combined entry transfer is 67,584 bytes (27.8%) smaller. Vendor is 218,747 bytes. | Byte-size comparison is not an installed rendering-speed claim. Automatic update timing, installed request waterfall and lazy-style visual checks remain unverified. |
| G — Dependency security | PASS | Audited full and production graphs; `npm audit fix` applied only compatible patches to cross-spawn 7.1.2, minimatch 11.0.13 and zod 4.6.7. `npm ci` passed. `npm audit --audit-level=low` and `npm audit --omit=dev --audit-level=low` both report 0 vulnerabilities. Raw before/after audit and explain JSON are saved in `documentation/desktop-startup-npm-*.json`. | No forced major upgrades. Patch-only lockfile change committed separately as `d75452f`. |
| H — Native critical path | BLOCKED | Added native QPC events for launch/recovery/window/backend/WebView2/bridge/navigation/paint/API/updater/quit and backend exit. Existing backend spawn/WebView2 setup already overlap. No unmeasured scheduling, recovery-scan or security-gate change was kept. | No ETW/WPR or installed timings to identify a beneficial critical-path optimization. Do not claim native startup gain. |
| I — Packaging and first-use | PARTIAL | Both current onedir packaging routes rebuilt successfully with Python 3.14, native extensions, launcher/updater and Inno Setup 6.7.3. Standard PyInstaller installer: 35,126,932 bytes, SHA-256 `66075592736589D4605A01D3CF64E93EF3AA860E4CAB2F8753D9AC69FDC8A85A`. Hybrid Nuitka installer: 44,668,254 bytes, SHA-256 `12C92A955965B1CC83C3F9C8B070D7736FCD723CA688E0DCE180F3C670D392A5`. Artifacts are local and unsigned. | No install, offline clean-machine check, artifact performance comparison or first-use latency test. Hashes identify build outputs only; they do not establish signature or runtime acceptance. |
| J — Installed app and signed updater | BLOCKED | Installed acceptance matrix reviewed. Production signing/verifier configuration was not changed; signature verification was not bypassed. | No isolated test installation or approved signed test artifacts/trust root. Fresh install, full-quit/relaunch, native dialogs, browser/hosted regression on installed Windows, signed update, rollback, crash/reboot and uninstall acceptance remain outstanding. |
| K — Regression and integration | PARTIAL | Source tests/builds below pass. Latest available `origin/main` is the recorded base; no IPC branch was merged. Local commits only; original checkout's unrelated Juniper working changes were preserved. | Merge readiness is **not ready** until installed app and signed updater gates pass. No push/merge performed. |

## Measurements and artifacts

- Python 3.14.7 source import profile: one `-X importtime` sample reported `fwmigrate.web` cumulative 643,959 µs and Flask 366,220 µs. This is not packaged startup time or p50/p95.
- Vite 8.3.5 production build: entry JS 129,082 B; entry CSS 46,509 B; combined 175,591 B; vendor chunk 218,747 B. Compared with recorded prior entry JS/CSS 126,053/117,122 B, combined entry is down 27.8%; no speedup is inferred.
- Startup harness: `scripts/benchmark_desktop_startup.py`. It has not generated a benchmark dataset because installed runs are blocked. No samples or results were fabricated.
- Python import traces: `documentation/desktop-server-importtime-raw.txt`, `documentation/desktop-startup-import-profile-before.txt`.
- npm audit snapshots: `documentation/desktop-startup-npm-audit-full.json`, `documentation/desktop-startup-npm-audit-prod.json`, `documentation/desktop-startup-npm-explain.json`, plus corresponding `*-after.json` files.
- Installer candidates (ignored local artifacts): `installer/FirewallMigrationTool-Setup-0.0.15-PyInstaller.exe`, `installer/FirewallMigrationTool-Setup-0.0.15-HybridNuitka.exe`.

## Final validation commands

| Command | Outcome |
|---|---|
| `.venv\Scripts\python.exe -m compileall -q src tests scripts` | PASS |
| `.venv\Scripts\ruff.exe check src tests scripts` | PASS — “All checks passed!” |
| `.venv\Scripts\python.exe -m pytest -q` | PASS — 1,642 passed, 1 skipped, 21 subtests passed (231.61s) |
| `cd src/frontend; npm test` | PASS — 174 tests, 0 failures |
| `cd src/frontend; npm run lint` | PASS |
| `cd src/frontend; npm run build` | PASS — TypeScript + Vite build |
| `cd src/frontend; npm audit --audit-level=low` | PASS — 0 vulnerabilities |
| `cd src/frontend; npm audit --omit=dev --audit-level=low` | PASS — 0 vulnerabilities |
| `Build Desktop App.bat installer` | PASS — PyInstaller onedir, native launcher/updater and Inno compile |
| `Build Desktop App (Nuitka).bat fast` | PASS — hybrid Nuitka onedir, native launcher/updater and Inno compile |

The A–K source/build run passed the repository regressions; the newer full regression outcome is recorded under Phase S below. Neither replaces the outstanding installed/runtime gates.

## Commits and next action

- `d75452f2ff5411125b579c64ac7bc5d3c85410f2 fix(frontend): patch audited dev dependencies` — dependency remediation.
- `495b672c58a55cebd858d3d12e148d1cbd84916f feat(desktop): refine startup readiness and measurement` — startup implementation, tests, trace profiles, audit evidence and this execution record.
- At the A–K checkpoint, the final diff check passed and the branch was two local commits ahead. The L–S follow-up commit and final status are recorded below.
- Next required external action: provide an authorized isolated Windows VM/test account and approved signed updater test artifacts; then run at least 30 serial warm full-quit samples per identical installed candidate plus the A–J installed acceptance and privacy/security matrices. Until then, keep this branch out of release/merge readiness.

## Official references verified

- [WebView2 user-data folder](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/user-data-folder), [security](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security), [local content](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/working-with-local-content), and [`ICoreWebView2_3`](https://learn.microsoft.com/en-us/microsoft-edge/webview2/reference/win32/icorewebview2_3?view=webview2-1.0.3967.48). The pinned SDK header was checked for API availability; runtime behavior is still not validated in the installed app.
- [BrowserProcessExited](https://learn.microsoft.com/en-us/dotnet/api/microsoft.web.webview2.core.corewebview2environment.browserprocessexited?view=webview2-dotnet-1.0.3856.49): process exit indicates WebView2 processes/resources have exited. Cleanup remains bounded and leaves the profile on timeout.
- [Python 3.14 performance counter](https://docs.python.org/3.14/library/time.html#time.perf_counter) and [Windows QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps): clocks support cross-process correlation on this Windows target.
- [npm audit](https://docs.npmjs.com/cli/commands/npm-audit/) documents compatible patch remediation and audit output.

## Phase L–S Follow-up

Follow-up status: source-only recovery work and packaging comparisons are complete; installed acceptance and measured performance remain blocked. The explicit Windows checks found no registered Hyper-V VM, Windows Sandbox, VMware `vmrun`, VirtualBox, QEMU, or listed WSL distribution. The host is an HP EliteBook 830 G6. No installation, uninstallation, active-session interruption, or production-path overwrite was performed.

| Phase | Status | Evidence / decision | Blocked evidence |
|---|---|---|---|
| L — Installed runtime | BLOCKED | Current PyInstaller and hybrid Nuitka candidate installers built from the same current source/runtime. No installation was attempted on the host because there is no isolated Windows installation. | No baseline installer. No fresh install, launch, offline, upload/extraction/report/Excel, dialogs, full Quit or uninstall acceptance. |
| M — Startup benchmarks | BLOCKED | Reused `scripts/benchmark_desktop_startup.py`; harness remains ready for serial full-Quit installed runs. | No instrumented baseline candidate pair or authorized install. Zero warm/cold samples, so no p50/p95, absolute/percentage timing, shutdown, process-tree memory/CPU/I/O or failure comparison is available. |
| N — Profile privacy | PARTIAL | Temporary per-run UDF remains default. Normal shutdown waits for WebView2 `BrowserProcessExited` up to 10s and leaves the profile intact on timeout. | No abandoned-profile sweeper added: without crash/runtime inspection, safe ownership, liveness and reparse-point rules cannot be verified. No synthetic canary or forced-kill/renderer/backend/corruption/disk/update recovery run. Persistent profiles remain rejected. |
| O — Backend watchdog | PARTIAL; code implemented | Native launcher now tags backend callbacks and trusted requests with generations; stale callbacks/auth handlers are rejected. It reports authenticated capabilities readiness independently of opt-in tracing. A 30s readiness deadline and authenticated WinHTTP `/api/capabilities` probe run away from the WebView2 STA every 15s; three failed probes trigger at most two restarts in 60s with 1s/3s backoff. Each restart gets a new dynamic port and token, aborts old WebView requests, re-registers generation-bound bridge state, reloads the UI, and warns that unfinished operations were interrupted. No operation is replayed. Recovery is disabled during shutdown/update. The probe is loopback-only, no-proxy, time-bounded, and fails closed unless redirects/cookies/authentication are disabled. | C++ compiles in both packaging pipelines; frontend handshake test passes. No live process crash, hung API, repeated-recovery, in-flight task, updater handoff or process-tree test; runtime acceptance is required before enabling this watchdog for release. |
| P — Measured optimization | BLOCKED | Secure HTTP and temporary profile fallbacks retained. No import, VHM, schedule or native critical-path changes were added from source-only evidence. | Needs installed timing/request-waterfall and first-use measurements. No Virtual Host Mapping prototype because exact-origin/auth/LNA/runtime gates are unavailable. |
| Q — Signed updater | PARTIAL / BLOCKED | Existing release-manifest test coverage was rerun: `pytest tests/scripts/test_release_manifest.py tests/web/test_web_update_and_chat.py -q` — 21 passed, including generated-key signature/hash negative paths. No production verifier/trust configuration changed. | No approved isolated signing identity/artifacts; no installed signed success/reject/interruption/rollback/relaunch test. |
| R — Packaging comparison | PARTIAL | Both current installers compiled. PyInstaller installer 35,129,070 B; hybrid Nuitka installer 44,672,805 B (+9,543,735 B, +27.2%). Staged payloads: 84,620,183 B and 93,214,847 B (+8,594,664 B, +10.2%). PyInstaller SHA-256 `FD394956C83B95008361815114E9346E5C5C12968ECA54720DF1FE11DC755D81`; hybrid Nuitka SHA-256 `D4A2EA635F78D2DF2B232EA2F5A3EA694CC4867D3A5746B88625DA5193230BAB`. | These are installer/staging sizes, not installed-size, startup, memory, extraction, or Excel timing results. No packaging default recommendation based on runtime is justified. |
| S — Final integration | PARTIAL | Latest `origin/main` fetch still equals base `f1f3d381`. Full suite: Python 1,642 passed, 1 skipped, 21 subtests; frontend 175 passed; compileall/Ruff passed; standard and hybrid package builds passed; diff check passed. Existing validated commits preserved. | No merge/push. Merge readiness remains blocked by L–N and Q acceptance gates. |

### Follow-up validation commands

- `.\.venv\Scripts\python.exe -m pytest -q` — 1,642 passed, 1 skipped, 21 subtests passed (249.18s).
- `.\.venv\Scripts\python.exe -m compileall -q src tests scripts` — passed.
- `.\.venv\Scripts\ruff.exe check src tests scripts` — passed.
- `cd src/frontend; npm test` — 175 passed, 0 failures.
- `cd src/frontend; npm run lint` and `npm run build` — passed in the final frontend check; both packaging scripts also ran the production build.
- `Build Desktop App.bat installer` and `Build Desktop App (Nuitka).bat fast` — both successful after the final C++ source revision; standard includes six native extensions and hybrid includes 20.
- Official references checked for [WinHTTP timeouts](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpsettimeouts), [WinHTTP redirect/cookie/auth option flags](https://learn.microsoft.com/en-us/windows/win32/winhttp/option-flags), [WebView2 STA threading](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/threading-model), and [WebView2 document-script removal](https://learn.microsoft.com/en-us/microsoft-edge/webview2/reference/win32/icorewebview2?view=webview2-1.0.1901.177).

### Follow-up commits and gates

- `2f79f6aa4e832c9ec66f8258fc214ca1bfbc58e1 feat(desktop): add bounded backend recovery` — generation-aware authenticated health handshake, timeout/probe recovery, stale callback rejection, recovery warning and frontend handshake test. Python/frontend tests and both latest installer builds passed before this commit.
- The first native compile exposed a forward-declaration ordering error in the recovery helper; the declaration was corrected and both final C++/installer builds then passed. A final WinHTTP hardening pass also makes the probe fail closed if redirect/cookie/auth suppression cannot be set.
- The three user-preserved commits remain unchanged: `d75452f`, `495b672`, `d739c86`.
- This progress update is the remaining documentation-only change. Latest `origin/main` still equals the base; the code commit is local only.
- Exact current candidate artifacts: `installer/FirewallMigrationTool-Setup-0.0.15-PyInstaller.exe` and `installer/FirewallMigrationTool-Setup-0.0.15-HybridNuitka.exe` (ignored local outputs).
- Required next authorization/environment: isolated Windows VM or disposable Windows test account and approved test signing identities/artifacts. Then build an instrumentation-equivalent main baseline, install both packaging variants, run the L/N/Q matrices, and collect at least 30 serial warm full-Quit samples per candidate plus separate cold runs. Until then, no installed acceptance or performance improvement is claimed.
