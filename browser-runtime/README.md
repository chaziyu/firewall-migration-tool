# Experimental browser runtime

This directory is an additional packaging target, not a replacement for the
native desktop or Docker runtime. Shared parsers, planner semantics and C++
are unchanged; browser-only runtime limits and draft retention differ. The generated site runs Pyodide 314.0.8 (Python 3.14)
in a dedicated worker, with native acceleration disabled and WSGI requests
handled by a tab-local Werkzeug client. Build assets and dependencies are
served from the same origin; no API fetch is forwarded to a server.

The branch-only Pages workflow builds the existing frontend at a relative
base and packages Python source and JSON resources. The generated artifact
is published only after Chromium and WebKit smoke tests of local capabilities,
vendor registry, synthetic FortiGate preview, Excel export, migration review
with 1,000 synthetic addresses, navigation and network guards. Linux WebKit
is not an iOS device memory test.
This is experimental, not a validated replacement for all vendors or workloads.

## Deployment

Set repository Settings > Pages > Source to GitHub Actions. If the github-pages
environment restricts deployments to the default branch, allow
feature/vpn-object-relationships specifically in Settings > Environments >
github-pages > Deployment branches and tags. The first push containing the
workflow triggers it; it never publishes from main. A workflow_dispatch trigger
is also present (GitHub may require the workflow on the default branch for
manual dispatch). A failed build leaves the previous Pages deployment intact.

## Limitations

Live collection, AI, desktop updates, active exposure probing and TSF
(threaded indexing) are deliberately blocked. Lifecycle network refresh is
not guaranteed; the packaged catalogs are available. All other routes are
provisional until tested, including other vendors and migrations. Browser
memory, runtime load time, native fallback performance, storage, and existing
frontend workspace persistence need validation before customer use. The
browser-only session does not provide server authentication. Never bundle
credentials or customer configuration samples. Test using synthetic data.

Local build: with the repository's configured Python and Node versions,
run python browser-runtime/build.py from the repository root on Linux.
Serve dist-web using an ordinary static HTTP server (not file://).

## Browser memory and recovery

The browser build retains at most four analysis entries within an estimated
128 MiB cache and 32 MiB of sealed sources. Source upload is limited to 16 MiB,
request bodies to 64 MiB and returned API bodies to 48 MiB. These are conservative
experimental limits, not guarantees of peak browser memory: parsing and JSON
serialization can allocate more before a limit is reached. Oversize requests or
responses fail explicitly; use native desktop mode for larger workloads.
Before migration preparation, recomputable derived cache entries are released
without revoking core models or source/session identities. Stale browser drafts
are released on revalidation; signed approval semantics remain unchanged.
The response transport transfers the already-copied JS byte buffer directly
when ownership and bounds permit. A bounded in-memory diagnostics function,
`fwmigrateBrowserDiagnostics()`, reports fixed operation classes, numeric timing,
response bytes and optional WASM linear-memory capacity. No payloads or filenames
are stored or transmitted. A tab-local sessionStorage marker contains only a
fixed operation class and may indicate an interrupted operation on reload; this
is not proof of a crash. No customer configuration is persisted for recovery.

## Startup assets

Universal wheels are installed during CI and packed as a site-packages archive. Application assets download in parallel with WASM initialization. Runtime assets are content-addressed; optional Service Worker caching is limited to an exact immutable asset allowlist, never API traffic, HTML or customer files. Startup diagnostics record cumulative stage times. Native packages and Flask imports retain their existing eager loading until safe deferral can be verified.

The Pages footer shows the build commit, not a desktop update action. File selection is allowed while the worker initializes; intercepted requests wait on the existing ready promise, with a browser-specific startup deadline. Migration catalog metadata is cached per page. Intermediate preparation passes no longer normalize review rows in the browser; the final pass retains the exact backend draft and all review items. Approval, recommendations and planner passes are unchanged.

## Local migration result transport

The browser-only Flask adapter retains one approval and one generated artifact in
worker memory. References are random, pair-scoped and cleared on new preparation,
approval, or session reset. A 128 MiB estimated retained graph limit is separate
from the unchanged 48 MiB API response cap. Final review rows and command arrays
are transferred in bounded pages; the existing React result and workbook views
still collect those pages, so this is not full UI-level lazy pagination. Full
approval and artifact evidence never needs to make a round trip through React.
Original backend checks run on the retained envelopes when building/exporting.
Large individual records/files and total process memory remain limiting factors.
The legacy ASA review-only paths do not use the approval/artifact protocol.

The full generation smoke test also downloads the verified native PAN-OS .set
artifact and checks the first and last synthetic addresses. Browser pages are
limited to 2,048 rows and normally 4 MiB per response; an individual large row
can still hit the existing 48 MiB hard response guard. The FortiGate-to-PAN-OS
frontend download closures retain only the opaque worker reference.

The generation and export smoke gate exercises 12,000 synthetic FortiGate address
objects in Chromium and Linux WebKit. This is a scale proxy, not the same as a
mixed production configuration or a physical iPhone. Oversized API responses
include a fixed stage name and numeric size, without customer evidence.
