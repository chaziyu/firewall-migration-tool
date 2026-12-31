# Phase 7–8 — WSGI Adapter & Web Worker Simplification

Repository: [firewall-migration-tool](https://github.com/chaziyu/firewall-migration-tool)  
Reviewed baseline: [`c4aba10`](https://github.com/chaziyu/firewall-migration-tool/commit/c4aba10fa052c76bcda7c2dfc6c32d433ff040c7) (`main`)  
Status: implementation proposal; no source changes or tests executed.

## 1. Objective and scope

Maintain one Flask application, one API and one shared processing implementation. Desktop and Local Web use HTTP; Static Web uses in-process WSGI inside a dedicated Pyodide worker. Remove duplicate configuration, authorization, session, file-processing and cleanup decisions from the browser adapter. Keep the actual transport and platform operations.

Complete Phase 7 before Phase 8. Treat Phases 1–5 and storage preparation (Phase 6A) as prerequisites: verify their actual merged interfaces before implementing this plan. Do not reimplement them in the adapter. If a prerequisite is absent, finish that specific shared function first or retain its existing safe behavior until migration is possible.

**OPFS is not a dependency.** Retain pinned Pyodide 314.0.8, read-only WORKERFS input, and MEMFS temporary output. Defer actual OPFS mounting, cross-tab persistent storage locking and larger extraction budgets to Phase 6B. Do not add a custom filesystem bridge, change WASM ABI, or introduce multiple Pyodide workers.

## 2. Fixed design decisions

| Setting | Desktop / Local Web | Static Web |
|---|---|---|
| Flask API | Shared | Shared |
| Transport | HTTP | In-process WSGI |
| Execution | Threaded | Inline |
| Parallel processing | Enabled | Disabled |
| Native target | Native | WASM |
| TSF concurrent jobs | 1 | 1 |
| Session idle TTL | 600 seconds | 600 seconds |
| Activity refresh / cleanup check | 60 seconds (Phase 3 target) | 60 seconds (Phase 3 target) |
| TSF export formats | Text, Excel, Word, PDF | Text, Excel, Word, PDF |
| Temporary storage | OS filesystem | MEMFS |
| Input file access | Authorized path / stream | Read-only WORKERFS |

The 600-second TTL and activity/cleanup intervals are Phase 3 targets, not assertions about the reviewed baseline. Preserve existing resource admission limits until their shared configuration is implemented and tested.

### Static Web effective budgets to preserve

| Limit | Value |
|---|---:|
| Configuration intake / TSF archive | 500 MiB each |
| FMC archive hard limit | 4 GiB (not a guaranteed browser capacity) |
| Check Point effective intake | min(512 MiB, source intake limit) |
| Ordinary request body | 64 MiB |
| Buffered response | 48 MiB |
| TSF extracted files / aggregate retained bytes | 512 MiB |
| TSF individual file | 64 MiB |
| TSF uncompressed scan | 2 GiB |
| TSF members / archive metadata | 50,000 / 16 MiB |
| TSF retained sessions | 2 |
| Analysis cache entries / bytes | 4 / 128 MiB |
| Sealed source budget | 32 MiB |
| Concurrent requests / exports / analysis loads | 1 / 1 / 1 |

Source intake limits and WSGI request-body limits are different: a mounted 500 MiB file must not be serialized as a 500 MiB JS request body. Do not increase either limit as part of this refactor. Preserve archive validation, budget accounting, privacy and safe cleanup.

## 3. Current implementation and ownership

| Existing file | Current responsibility | Target responsibility |
|---|---|---|
| `browser-runtime/wsgi_adapter.py` (188 lines at baseline) | App creation, configuration, mounted preview, WASM validation, reset, archive trim, dispatch | WSGI initialization, trusted request adaptation, bounded response transfer |
| `browser-runtime/python-worker.mjs` (337 lines) | Startup, lazy packages, reference catalog, mounts, queue, dispatch, cleanup | Single worker execution and browser-specific operations |
| `browser-runtime/bootstrap.js` | Fetch bridge, request tracking, cancellation, timeouts, worker reset | Preserve main-thread transport and worker generation ownership |
| `src/fwmigrate/web.py` | App factory, temporary-state cleanup, route registration | Shared backend entry point |
| `src/fwmigrate/web_support/request_controls.py` | Request admission, Host/Origin/loopback checks, feature checks, export limits | Shared request and feature authorization |
| `src/fwmigrate/web_support/request_source.py` / `file_source.py` | Source input and trusted file resolution | Shared bounded input normalization |
| `src/fwmigrate/web_support/downloads.py` / `application/contracts.py` | Artifact response and application contracts | Shared output handling |
| `src/fwmigrate/native_runtime/__init__.py` | Native/WASM module status and loading | Shared required-extension loading |
| `src/fwmigrate/application/tsf/sessions.py` / FMC `backup/workspace.py` | Archive ownership and session state | Shared lifecycle and retained input references |
| `browser-runtime/build.py` | Pinned runtime, engine assets, manifest and cache generation | Package and publish all required runtime files |

Use the final paths from earlier phases where they differ from these baseline paths. Proposed new filenames below are optional except where a real boundary is needed.

# Phase 7 — WSGI Adapter Simplification

## 7.1 Resolve configuration once at startup

Files: `browser-runtime/wsgi_adapter.py`, Phase 1 shared configuration resolver, browser runtime configuration, `src/fwmigrate/web.py`.

- Remove the inline dictionary of resource values from `initialize()` once the browser profile supplies the same resolved settings.
- Use the same resolved source, request and response limits for Flask, mounted input validation and WSGI transport checks. Distinguish transport caps from application limits.
- Keep the exact worker origin as trusted startup input. Validate it; retain private Flask test-client cookies and a fixed base URL.
- Initialize pending WASM extensions before importing modules that reference them. Delegate package completion and required-symbol validation to the Phase 4 native loader.
- Preserve startup timing metrics consumed by the worker and acceptance scripts.
- Keep one `create_app()` and one `app.test_client(use_cookies=True)` per worker generation; never open a listening socket.

Illustrative shape (adapt to actual Phase 1/4 APIs):

```python
def initialize(origin, *, wasm_modules):
    # Validate trusted startup inputs and configure pending native modules first.
    configure_wasm_extensions(wasm_modules)
    config = resolve_browser_config(origin)
    app = create_app(config)
    # Keep a private cookie jar and the resolved transport limits.
    return initialize_transport(app, origin)
```

The snippet describes responsibility, not a requirement to introduce `initialize_transport` as a new wrapper.

## 7.2 Normalize requests at the transport boundary

Files: `wsgi_adapter.py`, shared input helpers from Phase 2, `web_api/source.py`, `web_api/checkpoint_backup.py`, `web_api/fmc_backup.py`, `web_api/tsf.py`.

- Validate metadata type, method, relative `/api/` path, headers and request size before dispatch. Reject absolute URLs, foreign origins, ambiguous path encodings and unsupported mount operations; use canonical paths consistently for authorization and routing.
- Retain Host/Cookie/Content-Length/Authorization filtering and reject untrusted WSGI metadata. Never derive desktop authentication or trusted file hooks from caller-supplied headers or JSON.
- Pass mounted input only through worker-controlled internal metadata, with a fixed mount directory and file name, validated route and method, and safe ownership. A string path from user JSON is never sufficient authorization.
- Replace the `/api/preview` mutation of `request.__dict__["files"]` and `request.__dict__["form"]` with the shared input contract when equivalent behavior is available. Resolve original filename and form values at the trusted boundary; validate actual file size, not browser-reported length alone.
- Preserve the supported mounted routes: preview, FMC backup upload, Check Point backup upload and TSF upload. Do not create separate browser-only business endpoints.
- Read mounted data through a path or stream. Close handles at the correct lifetime boundary. Never delete the caller-owned source or read the entire archive into JS/Python solely to adapt the request.

## 7.3 Delegate authorization and session operations

Files: `wsgi_adapter.py`, `web_support/request_controls.py`, `web.py`, Phase 3/5 session and capability functions.

- Replace browser-specific feature denials with shared authorization **only after** proving equivalent fail-closed results for live collection, exposure probes, update and privileged desktop file operations.
- Preserve snapshot import as offline functionality. Do not confuse capability declarations with per-request permission checks.
- Preserve transport-level rejection of non-API URLs and unsafe mount requests. An adapter guard can remain where the shared route is intentionally absent; never convert a prohibited operation into an executable one.
- Move `/api/session/reset`, `/api/session/close` and `/api/session/touch` to shared owner-scoped API behavior, using Phase 3 authorization rather than live-device access as a proxy for session permissions.
- Baseline `_reset_workspace_caches()` already calls `clear_app_temporary_state(app)`; remove only the remaining duplicate dispatch special case when the shared route works for the worker. Keep application-wide cleanup reserved for trusted shutdown/single-worker teardown; do not reset another HTTP client's resources.
- Keep explicit worker restart for reclaiming WASM linear memory. A graceful shared reset can run first when the worker is idle; forced termination must remain possible without waiting indefinitely.
- Do not move GC, worker termination, or JavaScript mount release into vendor/business logic. Retain necessary runtime reclamation at the boundary.

## 7.4 Centralize retained mounts and cleanup policy

Files: `wsgi_adapter.py`, `application/tsf/sessions.py`, `application/source/cisco_ftd/fmc/backup/workspace.py`, `tsf/archive_storage.py`, shared lifecycle/storage helpers.

Baseline `finish_archive_request()` queries FMC active path, loops through TSF archive storages and calls `trim()`. Move the decision about live resources and cache trimming to shared lifecycle/storage code. Keep a small bridge returning the current retained mount paths as JSON; the JS worker owns unmounting.

- Return all authorized retained source paths, including active or leased readers and both sources of comparison operations.
- Trim only materialized cache files eligible for eviction; keep the current 32 MiB trim policy unless the preceding phases explicitly changed it.
- Close Python file/archive handles before JS unmount. Keep mounts referenced while a live session, job or streamed response needs them.
- On expiry/reset/failure, release only resources whose owners and active-operation protections permit cleanup.
- If retained-path enumeration fails, do not assume no paths are live. Fail safely, retain uncertain mounts and trigger controlled recovery/restart as appropriate.
- Continue using Phase 3 idle expiry and shared cleanup functions. No new lifecycle manager or filesystem manager.

## 7.5 Simplify dispatch and bound response encoding

Files: `wsgi_adapter.py`, `web_support/downloads.py`, `application/contracts.py`, Phase 2 public error mapping.

Target flow:

```text
Validate metadata and transport limits
  -> Normalize trusted headers / mounted input
  -> Dispatch to the shared Flask test client
  -> Encode status, allowed headers and bounded response body
  -> Close response and release eligible resources
```

- Preserve the existing response tuple `(status, headers_json, payload)` initially to avoid unnecessary JS changes.
- Preserve binary bytes, content type, attachment filename, status codes, safe error envelope and no-store policy. Strip hop-by-hop headers, Set-Cookie and stale encoding/length headers.
- Avoid collecting an unbounded response and only then checking its length. Prefer `buffered=False` and bounded iteration over the response body; use an accurate Content-Length as an early rejection when available, but enforce the real byte count regardless. Stop at the cap, close the iterable/response in `finally`, and release export permits and artifact reservations on success, rejection or error.
- Do not apply a global 48 MiB application limit to HTTP Desktop/Local output. Preserve the browser-specific `browser_response_limit` behavior and the fixed safe error message. Keep raw exception details and firewall data out of logs.
- Use one accumulated body if the existing transfer protocol requires bytes. Avoid additional encode/decode or `BytesIO` copies. Do not introduce a chunked protocol unless a measured bottleneck justifies it; document unavoidable Python-to-JS copies.

## 7.6 Phase 7 completion criteria

- Adapter no longer duplicates resource defaults, archive validation, capability policy or workspace cleanup decisions already provided by shared code.
- All existing supported offline routes use the same Flask app and public API contract in HTTP and WSGI.
- Mounted inputs remain read-only, owner-scoped and bounded; no leaked file handles or premature unmount.
- Browser request/response caps and forbidden-route behavior remain enforced.
- Reset/close/touch work under the shared session contract; expired or foreign sessions cannot be revived.
- Review total changed LOC and removed branches. Do not merely relocate the same policy into multiple wrappers.

# Phase 8 — Web Worker Simplification

## 8.1 Keep one initialization flow

Files: `browser-runtime/python-worker.mjs`, `browser-runtime/build.py`, optional `package-loader.mjs`.

- Keep one initialization promise and one Pyodide instance per worker generation. Report ready only after required core/bootstrap initialization succeeds.
- Retain parallel independent asset downloads during startup; this is JavaScript I/O concurrency, not parallel Python execution.
- Preserve pinned versions, manifest integrity, existing core/app extraction and import paths. Do not enable a Python networking bridge such as `pyodide-http`.
- Preserve useful startup and heap-capacity metrics without customer data. Heap capacity is not browser process memory usage.
- If new Python initialization helpers are outside `src/fwmigrate`, package them explicitly or place them in the existing application package. Avoid module-name collisions between shared and browser configuration.

## 8.2 Consolidate package loading without changing lazy behavior

Files: `python-worker.mjs`, `native_runtime/__init__.py`, `build.py`; optional `package-loader.mjs` only if it removes meaningful duplication.

- Share small helpers for resolving allowlisted asset URLs, validating manifest entries and integrity, and recording successful loads.
- Keep core, TSF and Excel WASM groups installed before synchronous Python dispatch when their operations require them. Package completion must mean required extensions actually import successfully. Report failed package state; do not silently fall back to incomplete processing.
- Text, Excel, Word and PDF are supported by default. Require the Excel/Word/PDF assets in the build manifest. Preserve lazy installation, hashes and required built dependencies.
- Preserve Excel's import-triggered loading until an explicit pre-dispatch rule is shown to cover **all** callers. Word/PDF are asynchronously loaded before their TSF export routes. Do not replace both with one generic eager loader just to reduce lines.
- Normalize pathname and export format once for package selection; handle trailing slash/query consistently with Flask. Use an explicit allowlist for export operations; malformed bodies must follow existing API error handling.
- Exclude control-only requests (capabilities, touch, reset/close, health ping) from unnecessary heavy package downloads, while keeping offline snapshot import and all compute routes functional.
- Keep the reference catalog loader separate in purpose: it fetches fixed same-origin assets, not customer data or session lifecycle state. Preserve filename allowlist, redirect rejection, byte caps, timeout, UTF-8 and shared catalog validation. Extract a helper only if this reduces duplication.

## 8.3 Consolidate WORKERFS integration

Files: `python-worker.mjs`, proposed `filesystem.mjs`, `wsgi_adapter.py` retained-path bridge.

Use a small module only if it simplifies existing code. Suggested operations:

```javascript
mountInput(file, requestId)     // returns trusted internal source path
releaseUnusedMounts(livePaths) // unmount only paths no longer retained
```

- Keep one worker-local mount registry. Validate request IDs and generate internal directory names; never use an uploaded filename as a filesystem path.
- Mount original `File`/`Blob` read-only using WORKERFS. No full `arrayBuffer()` conversion of mounted archives.
- Roll back a partially failed mount and release unused mounts after request completion, cancellation, expiry and reset. A failed release must not corrupt registry state.
- Keep MEMFS for all current temporary storage. Leave a clear initialization point for a future OPFS mount but do not add dummy APIs, persistent paths, or a second filesystem implementation now.
- Share storage policy with the backend; JS implements actual mount/unmount only.

## 8.4 Simplify queue, cancellation and progress

Files: `python-worker.mjs`, `bootstrap.js`, Phase 4 operation contracts, `src/frontend/src/api/client.ts` and `context/WorkspaceContext.tsx` where required.

- Retain a single serialized request queue. Synchronous Flask calls must never overlap within one Pyodide instance.
- Preserve request ID and worker-generation correlation. Validate control messages; pings/cancellation are not user activity for TTL.
- Check cancellation before enqueue execution, after awaiting readiness and asynchronous preparation, and before starting Python processing. Remove cancelled IDs and pending entries on all terminal paths; do not let late cancel messages grow an unbounded set.
- Queued cancellation skips the request. Running native/Python work cannot reliably be interrupted by a JS message while synchronous WASM occupies the worker. Do not claim otherwise. Keep cooperative cancellation where available; retain forced worker termination for active mounted/archive work and explicit reset, with truthful cancellation scope.
- Preserve request deadlines, idle health probes, pending rejection, worker-generation invalidation and fresh worker startup after fatal errors. Never let a stale response complete a newer request.
- Use the existing progress message shape and Phase 4 callback semantics. Emit only stage/fraction and matching ID; no filenames, raw configuration or exception details. Progress and polling must not refresh idle TTL by themselves.
- A failure in one request must not poison the queue or generate duplicate responses. A fatal startup/runtime failure should transition to failed state and reject pending requests instead of silently hanging.

## 8.5 Simplify JS/Python transfer and resource release

Files: `python-worker.mjs`, `wsgi_adapter.py`, `bootstrap.js`.

- Keep mounted-file requests body-free except for bounded trusted form metadata. Ordinary bodies retain the existing ArrayBuffer transfer and Python bytes conversion; validate caps before allocations where practical and at the adapter boundary.
- Continue using `result.toJs({create_pyproxies: false})`. Transfer standalone `ArrayBuffer` directly; copy only partial, shared or WASM-backed views when needed. Never transfer/detach the WASM heap.
- Use a small local bridge helper for temporary Python globals if it reduces repetition. Delete all globals and destroy PyProxy results even when one cleanup step fails.
- Preserve the original failure; cleanup failure must not overwrite an earlier failure or send a second response. Retain uncertain resources until safe recovery.
- Run shared expiry/retained-mount reconciliation through the queue. For an idle cleanup tick, use the existing shared cleanup function, not a new TTL implementation in JS. Browser background timers may be throttled: enforce expiry before access and on resume; do not promise exact wall-clock cleanup while suspended.
- Explicit reset should reclaim worker memory via termination as today. Page close is best effort; MEMFS disappears with the worker. OPFS crash recovery remains deferred.

## 8.6 Build, distribution and cache integration

Files: `browser-runtime/build.py`, `browser-runtime/bootstrap.js`, `browser-runtime/README.md`, existing build/static cache tests and CI workflows.

- The baseline `ENGINE_SCRIPTS` lists `bootstrap.js`, `python-worker.mjs`, `wsgi_adapter.py`. If helpers are added, include each file in the engine artifact, content hash and generated static cache allowlist. Validate relative ES module imports and Python startup paths against the built artifact, not only source checkout.
- Preserve immutable engine/package asset URLs, independent package caching and same-origin package verification. A helper change must invalidate the engine hash, without invalidating unchanged runtime/package tiers unnecessarily.
- Service Worker must continue to cache only allowed public static assets, never API responses, customer files, temporary artifacts or credentials. No extra Cloudflare service, paid tier, backend network endpoint or customer upload.
- Update README with the final division of responsibilities and explicitly deferred OPFS integration.

## 4. Target layout (minimal)

```text
browser-runtime/
  bootstrap.js           # Main-thread fetch bridge and worker lifecycle
  python-worker.mjs      # Runtime startup, queue, progress and dispatch
  wsgi_adapter.py        # In-process WSGI transport
  filesystem.mjs        # Optional: actual WORKERFS mount/unmount only
  package-loader.mjs    # Optional: shared asset/package loading helpers
  build.py              # Pinned build and asset manifest
src/fwmigrate/
  web.py                 # Shared Flask application
  runtime configuration # Actual Phase 1 implementation
  application/          # Shared processing, contracts and session state
  web_support/          # Shared request/response and security helpers
  storage/              # Shared ownership, safe cleanup and lifecycle policy
  native_runtime/       # Required native/WASM extension loading
```

Do not create optional files solely to meet this tree. A small local function is preferable to a new module/class when there is no distinct responsibility. No framework, adapter inheritance hierarchy, second API, event bus, or universal resource manager.

## 5. Thin critical verification suite

Reuse current suites rather than adding a new architecture-test hierarchy. Relevant existing paths include `browser-runtime/test_wsgi_adapter.py`, `browser-runtime/smoke.cjs`, `src/frontend/tests/platform/browserRecovery.test.mjs`, `src/frontend/tests/api/client.test.mjs`, `tests/web/test_security.py`, `tests/web/test_runtime.py` and `tests/infrastructure/test_storage.py`. Verify actual test commands against the current workflows.

| Critical scenario | Expected behavior |
|---|---|
| HTTP vs WSGI offline processing | Equivalent result/error semantics for the same fixtures and session ownership |
| Required WASM package load | Pending -> loaded; missing/corrupt package fails closed, no hidden fallback |
| TSF text/Excel/Word/PDF export | Valid content and download headers; lazy packages load correctly in real Chromium |
| Mounted input | Large file avoids whole-file request serialization; archive integrity and bounds enforced |
| Unsafe path/header/origin/privileged operation | Rejected; no desktop authorization spoofing, external device access or path traversal |
| Oversized body / streamed response | Safe rejection at 64/48 MiB boundaries; response, export permit and artifact spool released |
| Shared TTL and ownership | Activity refreshes valid owned resources; polling does not; expired or foreign resources cannot revive |
| Close/reset/failure | No deletion of active or caller-owned files; eligible mounts released; worker reset reclaims memory |
| Queued/running cancellation | Queued request skipped; active task handled cooperatively or worker reset; no stale/double response |
| Failure followed by valid request | Recoverable queue remains usable; fatal failure reported and fresh worker works |
| Built engine asset/cache integrity | All helpers load from hashed engine; customer data excluded from cache and network transfer |

Use synthetic fixtures and fake clocks for timeout tests; no real ten-minute waits. Retain native and browser build/acceptance coverage. Test the built Static Web in Chromium with actual WASM extensions and required document dependencies; a Flask test client alone cannot verify JS/WASM integration. Check startup time, large archive ingestion, export time, peak heap capacity and retained temporary resources against the same baseline fixtures. Compare total touched LOC, duplicate branches and modules; do not sacrifice security or speed to achieve an arbitrary LOC reduction.

## 6. Rollout order and acceptance

1. Confirm earlier shared contracts are present; record baseline behavior and test results.
2. Implement Phase 7 configuration/input delegation, then shared capability and lifecycle delegation, then bounded response transfer. Verify each change before deleting the old path.
3. Implement Phase 8 initialization/package helpers, mount operations, queue/transfer cleanup and build packaging. Preserve compatibility with the Phase 7 bridge throughout.
4. Run backend critical tests, frontend recovery tests and real Static Web build/smoke acceptance. Confirm Desktop and Local Web still use their original parallel/native path.
5. Remove dead constants, imports, wrappers, obsolete adapter branches and implementation-specific duplicate tests only after equivalent protection is verified.
6. Update runtime documentation. Record before/after total LOC, remaining platform-specific branches, parity and performance results. Keep actual OPFS adoption as a separate later change.

**Definition of done:** one shared backend and API; WSGI handles transport only; worker handles browser runtime mechanics only; resource/security/lifecycle policy is not duplicated; existing formats and features remain available; safety checks, memory bounds and zero-whole-archive-copy input are preserved. No OPFS upgrade or increase in browser resource limits.

## 7. Review limitations

This plan is based on the inspected main commit and the agreed earlier phase designs. Earlier phase implementation paths may differ when merged. Exact build/test commands and performance measurements must be confirmed during implementation. The proposed response iteration, helper filenames and cleanup-tick scheduling are design decisions, not existing verified functionality. No repository edit, browser execution or benchmark was performed for this document.
