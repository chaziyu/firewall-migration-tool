# Desktop Startup Refinement — A–K Execution Record

Branch: `codex/desktop-startup-refinement`
Base / latest `origin/main` checked: `f1f3d38142ad7c97b5309e3c4ae7c8d94dc49bd7` (`v0.0.15`)
Worktree: `C:\Users\ziyu.cha-c\.codex\worktrees\desktop-startup-refinement\firewall-migration-tool`
Status: implementation and source/build regressions complete; installed acceptance is blocked by lack of an authorized isolated Windows environment.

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

Run full architecture/native/security/updater/hosted regression requirements through the repository test suite and build checks; they do not replace the outstanding installed/runtime gates. Final full Python outcome and implementation commit SHA must be added before delivery.

## Commits and next action

- `d75452f2ff5411125b579c64ac7bc5d3c85410f2 fix(frontend): patch audited dev dependencies` — dependency remediation.
- `495b672c58a55cebd858d3d12e148d1cbd84916f feat(desktop): refine startup readiness and measurement` — startup implementation, tests, trace profiles, audit evidence and this execution record.
- Final diff check: `git diff --cached --check` passed. Latest `origin/main` still equals the branch base; branch is two local commits ahead and clean after commit.
- Next required external action: provide an authorized isolated Windows VM/test account and approved signed updater test artifacts; then run at least 30 serial warm full-quit samples per identical installed candidate plus the A–J installed acceptance and privacy/security matrices. Until then, keep this branch out of release/merge readiness.

## Official references verified

- [WebView2 user-data folder](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/user-data-folder), [security](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security), [local content](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/working-with-local-content), and [`ICoreWebView2_3`](https://learn.microsoft.com/en-us/microsoft-edge/webview2/reference/win32/icorewebview2_3?view=webview2-1.0.3967.48). The pinned SDK header was checked for API availability; runtime behavior is still not validated in the installed app.
- [BrowserProcessExited](https://learn.microsoft.com/en-us/dotnet/api/microsoft.web.webview2.core.corewebview2environment.browserprocessexited?view=webview2-dotnet-1.0.3856.49): process exit indicates WebView2 processes/resources have exited. Cleanup remains bounded and leaves the profile on timeout.
- [Python 3.14 performance counter](https://docs.python.org/3.14/library/time.html#time.perf_counter) and [Windows QPC](https://learn.microsoft.com/en-us/windows/win32/sysinfo/acquiring-high-resolution-time-stamps): clocks support cross-process correlation on this Windows target.
- [npm audit](https://docs.npmjs.com/cli/commands/npm-audit/) documents compatible patch remediation and audit output.
