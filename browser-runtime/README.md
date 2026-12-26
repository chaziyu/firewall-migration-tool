# Experimental browser runtime

Static Web is a packaging target for the shared React/Vite frontend and Flask modular monolith, alongside Windows Desktop. The [build script](build.py) pins the Pyodide version, packages Python source, JSON resources, and required WASM builds of the shared C++ extensions for the pinned PyEmscripten ABI, and builds Vite at a relative base. The browser runs in a dedicated worker with lazy per-group WASM loading and explicit errors if a required package fails to load (no silent Python fallback). The tab-local Werkzeug client dispatches intercepted API requests to Flask without sending them to a remote migration server. Shared parsers, planners, approval checks and vendor semantics remain authoritative.

## Deployment and local build

Open the [Cloudflare application](https://firewall-migration-tool.23120943.workers.dev/) (the actual URL is recorded in the deployment job summary). The [Cloudflare workflow](../.github/workflows/cloudflare.yml) builds and tests main, then deploys the verified artifact using `CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` repository secrets (Workers Scripts: Edit). Manual dispatch is available on main. A failed build leaves the last successful deployment online. Disable the old GitHub Pages site in repository Settings > Pages after verifying Cloudflare; removing its workflow does not unpublish an existing site.

The edge Worker checks trusted Cloudflare IP geolocation before serving every asset (`run_worker_first = true`). Only `MY` is allowed; missing and other countries receive 403. GET and HEAD are the only allowed network methods. The edge sets the existing CSP plus HTTP-only `frame-ancestors 'none'`, clickjacking, MIME, referrer, browser permission and cross-origin resource protections. The shared CSP source is `security-policy.json`; the HTML meta policy remains for local/IIS hosting. Preview URLs are disabled. No account login or remote Python backend is introduced. This is a geographic filter, not identity authentication: Malaysian VPN exits and previously downloaded/PWA-cached assets can bypass the geographic restriction on future offline use. All Worker invocations count toward the Workers plan quota.

On Windows, double-click [Run Static Web.bat](../Run%20Static%20Web.bat). It reuses the project Python 3.14 environment and Node dependency preparation, runs the browser transport unit tests, builds the static artifact, and opens http://127.0.0.1:8765/. A failed step stops the launcher. Press Ctrl+C to stop the loopback static server. The launcher rebuilds the artifact each time; it does not start a Flask HTTP server.

For manual builds, use the repository's configured Python and Node versions and install the project dependencies into the selected Python environment first. From the repository root run:

```sh
python -m pip install -e '.[dev,collection]'
python -m unittest discover -s browser-runtime -p 'test_*.py'
python browser-runtime/build.py --serve
```

Open http://127.0.0.1:8765/ for a local static build. The deployment build tests the artifact at the origin root and checks individual asset sizes against Cloudflare limits. Do not open the site using file://. The generated `dist-web/` directory is ignored by Git; regenerate it with the build script instead of committing deployment output.

## Startup and caching

`build.py` splits the artifact into independently cached immutable tiers so updating `src/fwmigrate/` never invalidates Pyodide WASM or pure-Python package caches:

- `runtime/pyodide-<version>-<hash>/`: pinned Pyodide WASM core and essential built wheels (document-export dependencies are packaged but not loaded until requested).
- `packages/core-<hash>.zip`: core pure-Python runtime dependencies; a separate immutable Excel package contains `openpyxl` and `et-xmlfile` and loads on first import. Separate Word and PDF packages are loaded only on the corresponding TSF export request, together with the pinned built dependencies.
- `engine/<hash>/`: `application.zip`, `bootstrap.js`, `python-worker.mjs`, `wsgi_adapter.py`, `migration_transport.py`, and `manifest.json`.
- `version.json` and `web.config`: root release metadata and IIS static hosting configuration.

The optional Service Worker caches only exact allowlisted URLs in per-tier buckets (`runtime`, `package-core`, `package-excel`, `package-word`, `package-pdf`, `engine`, `assets`). It never caches HTML, `version.json`, API responses, or customer files. Updating `engine/` preserves unchanged runtime and package buckets. Each package ZIP has its own content-derived identity.

The worker initializes with `BROWSER_RUNTIME=True` in `create_app()`, skipping unsupported route registrations (`update`, `chat`) while preserving fail-closed 403 responses in `wsgi_adapter.py`. File selection is available during startup. Calling `Reset Workspace` invokes `fwmigrateResetBrowserWorker()` to terminate the worker (reclaiming WebAssembly linear memory) and start a fresh worker. Request abort signals forward `{type: 'cancel', id}` to skip queued work before Python executes.

Run `python browser-runtime/build.py --pack-zip` to emit `FirewallMigrationTool-Web.zip` and `SHA256SUMS.txt` for [Windows Server IIS deployment](../docs/deployment/windows_server.md).

## Memory and migration transport

| Guard | Browser value |
| --- | --- |
| Configuration intake | 500 MiB (acceptance limit; not a memory guarantee) |
| Check Point native backup | 500 MiB effective (512 MiB parser ceiling) |
| FMC native backup | 4 GiB (large-offset support requires local validation) |
| PAN-OS TSF archive | 500 MiB acceptance ceiling |
| TSF extracted contents | 512 MiB aggregate, up to two sessions for comparison |
| TSF individual extracted file | 64 MiB |
| TSF gzip scan | 2 GiB / 50,000 entries |
| Request body | 64 MiB |
| Individual API response | 48 MiB |
| Analysis cache | 4 entries / estimated 128 MiB |
| Sealed source cache | 32 MiB |
| Concurrent analysis loads | 1 |
| Migration retained graph | estimated 128 MiB per retained envelope |
| Result page | up to 2,048 rows; normally up to 4 MiB |

Mounted inputs bypass the transport body limit but not the shared source and archive limits. No OPFS or persistent customer-data storage is used. The limits in [WSGI adapter](wsgi_adapter.py) and [migration transport](migration_transport.py) are authoritative. They are not a total process memory cap. Parsing, approval, rendering, integrity checks and serialization can allocate additional memory before a guard is reached.

Derived report caches are reclaimed before migration preparation, approval and generation. Core analysis, session authorization and signed evidence are retained as required. Stale browser drafts are released on revalidation. The browser reuses migration catalog metadata and avoids normalizing intermediate review rows; all original planner and revalidation passes remain required.

For reviewed approval-and-build pairs, the browser transport retains the full approval and generated artifact in the tab-local worker and uses random pair-scoped references. New preparation, approval or session reset clears prior retained envelopes. Lightweight result projections and paged command/review arrays avoid transferring full signed evidence to React and back. Migration result pages are still collected by the existing migration adapter. Read Config loads the selected deferred inventory as one virtualized table. If the browser response limit is exceeded, bounded server-side chunks are collected automatically before displaying the full dataset. The existing bounded analysis cache may retain a projection; the underlying vendor model is not lazily parsed by chunk. The Excel bundle is loaded by an import-triggered, same-origin worker request and verified against the build manifest. The FortiGate-to-PAN-OS download closures retain only the opaque reference. Existing backend artifact verification remains in effect. The legacy ASA review-only paths do not use this protocol. Large individual records or files can still exceed the hard response limit.

See [migration exports](../docs/architecture/migration.md) for filtered planned/final review CSV and other export contracts.

## Security and limitations

The site serves static build assets from the same origin and does not provide server authentication. Live collection, active exposure probing, Ask AI (including CTC AI over LAN/VPN), native update operations are blocked. Static navigation omits Live Collect; supported offline configuration snapshot imports remain available through Read Config. FMC and Check Point offline native backups use the same parsers and report services as Local / Desktop. The worker mounts selected File objects read-only via WORKERFS instead of buffering the archive as an HTTP body. FMC mounts remain available during revision selection; other mounts are released after processing. Cancellation of an active mounted operation terminates the worker. PAN-OS TSF uses the shared safe extractor and log/investigation services, with inline execution and sequential search in the worker. Mounted ZIP archives are catalogued without full extraction. Existing analysis readers materialize selected files into the ephemeral filesystem, verify complete members and trim each session cache to 32 MiB after each request. Up to two ZIP sessions can retain their read-only mounts; total catalogued extractable content remains limited to 512 MiB, and a single entry to 64 MiB. Gzip TAR archives retain bounded streaming extraction; random access would require rescanning compressed data. No OPFS or persistent source storage is introduced. Browser memory, parser fallbacks and large-file offsets still require laptop acceptance testing; use Local / Desktop if processing exceeds browser capacity. General external network requests remain blocked except credential-free GET requests for the dedicated [CVE API](https://security-cve-api.23120943.workers.dev/manifest.json) manifest and immutable release index (`/releases/{64-character lowercase SHA-256}/index.json`). The separate [CVE Monitor website](https://security-cve-monitor.23120943.workers.dev/) is only a navigation link. If an index disappears during publication, the client re-reads the manifest and retries once before using last-known-good data. Related CVEs are fetched and validated directly in the browser; no customer configuration or firmware information is sent. Ask AI displays local setup guidance only: use the Windows desktop app or Local Mode Web.bat, connect to CTC LAN/VPN, and import the approved provider JSON. Direct browser CTC integration is not included. Lifecycle refresh uses only fixed same-origin lifecycle catalog assets; bundled catalogs remain available offline. Never embed credentials or customer configuration samples in static assets, repository files, caches or diagnostics. Use synthetic inputs; customer use and cross-vendor workloads remain unvalidated. CSV output is not sanitization.

## Verification and troubleshooting

The static deployment gate runs browser migration transport unit tests, targeted review CSV component checks, checks that AI API routes return 403 and the Ask AI dialog contains only local setup guidance, and Chromium tests of local capabilities, vendor registry, preview, Excel export, project navigation, network guards, migration review and full FortiGate-to-PAN-OS generation/download with 12,000 synthetic address objects. The gate checks the first and last generated addresses. The current planned CSV smoke check exports all filtered synthetic records before generation; the final CSV download is exercised when excluded/review rows exist. Check workflow results for actual pass/fail status. Safari on physical iPhone/iPad is tested manually; Chromium does not establish iOS memory stability, mixed production configuration performance or full pair compatibility.

- README or 404 instead of the app: check the Cloudflare deployment workflow and origin-root navigation.
- Old UI or old error wording: check the last successful deployment and sidebar build identifier; reopen the page and reselect the file after a successful deployment.
- Runtime startup failure: use explicit retry. For local Windows builds use the launcher (explicit JavaScript module and WASM MIME types); if an older service worker cached incompatible responses, test in a fresh InPrivate window or clear site data for 127.0.0.1:8765. Check DevTools Console for worker initialization errors. If a reload interruption marker survives, it identifies the previous operation class, not proof of a crash.
- HTTP 413: response guards can report a fixed operation class and response size; use a smaller test configuration or native desktop for workloads beyond the browser budget.

The bounded in-memory `fwmigrateBrowserDiagnostics()` function reports operation classes, timings, response sizes and WASM linear-memory capacity, not total browser RSS. Startup metrics include cumulative manifest, runtime module, WASM, asset and package readiness milestones; independent archive extraction, Python initialization, native configuration, backend import, Flask creation and transport setup durations. FMC and TSF services initialize on their first browser request, while desktop initialization remains unchanged. Pure-Python package ZIPs have separate cache identities so optional document package updates do not invalidate core dependencies. Compare cold and cached startup as well as first-operation latency; no customer data is needed. The recovery sessionStorage marker stores only an operation class. Neither diagnostic mechanism stores or transmits customer payloads or filenames, and it does not persist configurations for recovery. Report only measured results and use synthetic data for shared diagnostics.

## Mandatory WASM extensions build

On a Linux build machine with Python 3.14:

```sh
python -m pip install pyodide-build==0.39.4
python -m scripts.build.build_wasm_exts --split
python browser-runtime/build.py --wasm-wheel browser-runtime/.cache/wasm-extensions
```

The cross-build script uses the shared eight-extension manifest (`native_extension_modules()`) and pins the cross-build environment to Pyodide 314.0.8. Generated wheels are ignored by Git. `build.py` requires complete WASM coverage via `--wasm-wheel` or `FWMIGRATE_WASM_WHEEL` before modifying build artifacts. To consume a trusted prebuilt wheel directory on Windows, set `FWMIGRATE_WASM_WHEEL` to its path before running Run Static Web.bat; missing or incomplete wheels fail explicitly. The build adds each wheel and its SHA-256 to the local Pyodide lock; the split build creates core, TSF and Excel wheels. The worker installs each group lazily on its first relevant API request before synchronous Python dispatch and marks it complete only after verification succeeds; a missing or failed package raises an explicit error rather than falling back to Python. The combined legacy wheel is also accepted when it provides all eight extensions. Do not use wheels from untrusted sources.

The Build Static Web workflow restores pip/npm downloads, native binaries with their existing compiler fingerprints, exact-source split WASM wheels, pinned Pyodide downloads and Chromium binaries. Missing or changed native/WASM components are rebuilt; all wheel groups and host modules are verified before packaging. Workbook parity and frontend tests run before cross-compilation. The full 12,000-address browser acceptance remains required. Cache misses use the clean build path. ZIP member metadata is normalized; release identity stays in version.json and the frontend update notice. The workflow runs Chromium acceptance with mandatory WASM execution (`EXPECT_WASM=1`) without publishing to Cloudflare. Current Word/PDF runtime behavior and real large-archive memory performance require acceptance testing.

Runtime directories include a content hash covering the local package lock, WASM wheels and Pyodide assets. A new engine build cannot accidentally use a cached lock or wheel from a different runtime. Request failures report a fixed local processing stage (WASM, document packages, file mount, dispatch, response conversion, cleanup or runtime); diagnostics contain no source configuration or exception text. Reload after a runtime/cleanup error; retry a failed asset request while online.

Cloudflare serves HTML, version metadata and startup/service-worker scripts with `no-store`; other successful assets are privately revalidated, including 304 responses. Service-worker updates wait for old controlled tabs to close. The static entry point shows a startup message and retries a failed initial module once, without reloading an active workspace. The existing browser acceptance runs through local Wrangler with simulated Malaysian edge metadata, logs startup measurements for a fresh browser context, reload and reopen, verifies independent package cache identities, and checks recovery from a failed initial module. This does not replace live deployment verification.

### Lifecycle catalog maintenance

Cloudflare's separate scheduler dispatches `refresh-lifecycle.yml` on main daily; there is no GitHub cron. The workflow checks FortiOS, PAN-OS and ASA public software sources, validates candidates and commits changed catalogs directly to main after lifecycle regression tests pass. On Monday UTC (or when manually selecting the hardware input) it also collects hardware and compatibility evidence in the lifecycle-candidate artifact. Hardware mappings, verified-date conflicts and preferred releases require human review; no automatic hardware removals or upgrade recommendations. Source failures retain the previous data. A normal non-force push protects concurrent main changes; if rejected, the candidate remains in the artifact and a later refresh can retry from current main. The workflow uses its default token with contents and actions write permission, and explicitly dispatches the Cloudflare workflow after a successful changed-catalog commit. No branch or review PR is created. If dispatch fails, rerun the Cloudflare deployment manually. New desktop versions retrieve the complete published catalog from the existing Cloudflare host with a validated last-known-good cache. Browser runtime retrieves the same fixed assets into worker memory. Existing older desktop installations still use their previous refresh behavior. All upstream vendor collection is isolated to the maintenance script; runtime evaluation never contacts vendor feeds.

### Returning to an idle workspace

The browser edition probes the local worker only on foreground return after a long hidden period (or back/forward restoration). Requests have a ten-minute foreground deadline; hidden-tab time does not count. A missed idle probe is advisory and does not terminate the worker; a later response clears the notice. If the worker fails or remains unresponsive, restart the engine explicitly. Loaded React reports remain in memory; text-source requests can use the existing source rehydration path, but worker-only archive sessions, approvals and artifacts must be reopened or regenerated. No automatic API replay or workspace reload is performed. A render error displays an in-app recovery boundary. Post-startup asset failures and newer build metadata prompt an explicit reload only; browser discard detection explains that the original memory-only workspace cannot be recovered. No configuration data is persisted or sent for these checks.
