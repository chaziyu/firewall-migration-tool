# Experimental browser runtime

An additional packaging target for the existing React/Vite frontend and Flask modular monolith, not a replacement for desktop or Docker. The [build script](build.py) pins the Pyodide version, packages Python source and JSON resources, and builds Vite at a relative base. Native C++ acceleration is disabled; existing Python fallbacks run in a dedicated worker. The tab-local Werkzeug client dispatches intercepted API requests to Flask without sending them to a remote migration server. Shared parsers, planners, approval checks and vendor semantics remain authoritative.

## Deployment and local build

Open the [Pages application](https://chaziyu.github.io/firewall-migration-tool/). Repository Settings > Pages > Source must be GitHub Actions. If the github-pages environment restricts deployment branches, explicitly allow feature/vpn-object-relationships in Settings > Environments > github-pages > Deployment branches and tags. The [Pages workflow](../.github/workflows/pages.yml) is restricted to that branch; it does not deploy main. Manual dispatch may require the workflow on the default branch. A failed workflow leaves the last successful deployment online.

Use the repository's configured Python and Node versions on Linux. From the repository root run:

```sh
python -m unittest discover -s browser-runtime -p 'test_*.py'
python browser-runtime/build.py
python -m http.server 8765 --bind 127.0.0.1 --directory dist-web
```

Open http://127.0.0.1:8765/ for a local static build. The CI workflow separately mounts the artifact at the project subdirectory and checks navigation there. Do not open the site using file://.

## Startup and caching

CI installs universal Python wheels and archives the pure-Python site-packages tree. The worker downloads the application and pure-package archives alongside WASM initialization, loads native WASM dependencies, extracts the archives and initializes Flask. Native package loading and Flask imports remain eager until safe deferral is verified. File selection is available during startup; local API processing waits for worker readiness. Browser-specific startup deadlines replace the short native capability polling deadline. Explicit retry after terminal worker failure reloads the page.

The optional Service Worker caches only content-addressed static runtime assets from an exact allowlist. It does not cache HTML, API responses or customer files. Caching is best effort; a full page reload still initializes a fresh runtime and completely offline startup is not guaranteed. The sidebar footer displays the build identifier, not a desktop updater.

## Memory and migration transport

| Guard | Browser value |
| --- | --- |
| Source upload | 16 MiB |
| Request body | 64 MiB |
| Individual API response | 48 MiB |
| Analysis cache | 4 entries / estimated 128 MiB |
| Sealed source cache | 32 MiB |
| Concurrent analysis loads | 1 |
| Migration retained graph | estimated 128 MiB per retained envelope |
| Result page | up to 2,048 rows; normally up to 4 MiB |

The limits in [WSGI adapter](wsgi_adapter.py) and [migration transport](migration_transport.py) are authoritative. They are not a total process memory cap. Parsing, approval, rendering, integrity checks and serialization can allocate additional memory before a guard is reached.

Derived report caches are reclaimed before migration preparation, approval and generation. Core analysis, session authorization and signed evidence are retained as required. Stale browser drafts are released on revalidation. The browser reuses migration catalog metadata and avoids normalizing intermediate review rows; all original planner and revalidation passes remain required.

For reviewed approval-and-build pairs, the browser transport retains the full approval and generated artifact in the tab-local worker and uses random pair-scoped references. New preparation, approval or session reset clears prior retained envelopes. Lightweight result projections and paged command/review arrays avoid transferring full signed evidence to React and back. The current UI collects the result pages; it is not true on-demand UI pagination. The FortiGate-to-PAN-OS download closures retain only the opaque reference. Existing backend artifact verification remains in effect. The legacy ASA review-only paths do not use this protocol. Large individual records or files can still exceed the hard response limit.

See [migration exports](../docs/architecture/migration.md) for filtered planned/final review CSV and other export contracts.

## Security and limitations

The site serves static build assets from the same origin and does not provide server authentication. Live collection (except supported offline snapshot import), active exposure probing, Gemini, native update operations and TSF indexing are blocked. Normal application requests remain local; the opt-in CTC-only worker is the exception described below. Lifecycle network refresh is not guaranteed; bundled catalogs are available. Never embed credentials or customer configuration samples in static assets, repository files, caches or diagnostics. Use synthetic inputs; customer use and cross-vendor workloads remain unvalidated. CSV output is not sanitization.

## Optional CTC AI test

Connect to the approved CTC LAN or VPN and open Ask AI. Import the existing department-approved CTC provisioning JSON (schema version 1, provider ctc, enabled 1, private IPv4 API base URL, model, API token, optional timeout and explicit allow_http 1 for HTTP). Do not import an OpenClaw administrator/master gateway token. The base URL must include the API path, without the chat/completions suffix. Only canonical RFC1918 literal addresses are accepted; DNS, public and loopback endpoints, URL credentials, redirects and arbitrary proxy requests are rejected. The token stays in the dedicated inference worker's memory. No provider profile or chat history is saved to browser storage, GitHub or the Python backend. Refresh or leave the page to clear credentials; workspace reset clears chat context without removing the imported token.

Open Provider settings and select Test connection. This sends only the synthetic prompt "Reply OK." to the configured OpenAI-compatible endpoint. No network call is made on import or startup. After a successful test, ask questions with approved synthetic input only. The existing Python summary and workspace metadata logic prepares bounded context locally; only that context, bounded conversation and question are sent to the imported provider. The response is treated as text, and active-token echoes are redacted.

The main document retains its same-origin connect-src policy and normal API interception. A separately loaded dedicated worker performs the only intentional CTC inference requests. Worker scripts have their own security context; endpoint validation, browser local-network permission, CORS, explicit HTTP opt-in, no redirects, omitted cookies and response limits enforce the restricted transport. This is not an OS network allowlist or a guarantee that arbitrary compromised client code cannot make network requests.

CTC must approve the use of this client and allow the browser origin (https://chaziyu.github.io), POST/OPTIONS and Authorization/Content-Type in CORS. On supporting Chromium builds, the fetch request declares the local address space. Browser and corporate policies may deny permission; Safari and physical iOS compatibility are unverified. HTTP does not encrypt the bearer token or prompt. If the test fails, verify LAN/VPN reachability, CORS, permission and HTTP support using approved synthetic credentials; do not disable browser security or expose CTC AI publicly. Native Local Mode Web remains the fallback.

## Verification and troubleshooting

The Pages gate runs browser migration transport unit tests, CTC worker unit tests with mocked Fetch, local CTC provisioning/context checks, targeted review CSV component checks, and Chromium/Linux WebKit tests of local capabilities, vendor registry, preview, Excel export, project navigation, network guards, migration review and full FortiGate-to-PAN-OS generation/download with 12,000 synthetic address objects. The gate checks the first and last generated addresses. The current planned CSV smoke check exports all filtered synthetic records before generation; the final CSV download is exercised when excluded/review rows exist. Check workflow results for actual pass/fail status. Linux WebKit does not establish physical iPhone memory stability, mixed production configuration performance or full pair compatibility.

- README or 404 instead of the app: check Pages Source is GitHub Actions and project-subpath navigation.
- Old UI or old error wording: check the last successful deployment and sidebar build identifier; reopen the page and reselect the file after a successful deployment.
- Runtime startup failure: use explicit retry. If a reload interruption marker survives, it identifies the previous operation class, not proof of a crash.
- HTTP 413: response guards can report a fixed operation class and response size; use a smaller test configuration or native desktop for workloads beyond the browser budget.

The bounded in-memory `fwmigrateBrowserDiagnostics()` function reports operation classes, timings, response sizes and optional WASM linear-memory capacity, not total browser RSS. The recovery sessionStorage marker stores only an operation class. Neither diagnostic mechanism stores or transmits customer payloads or filenames, and it does not persist configurations for recovery. Report only measured results and use synthetic data for shared diagnostics.
