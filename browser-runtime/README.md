# Experimental browser runtime

This directory is an additional packaging target, not a replacement for the
native desktop or Docker runtime. The existing Flask, Python, React and C++
sources are unchanged. The generated site runs Pyodide 314.0.8 (Python 3.14)
in a dedicated worker, with native acceleration disabled and WSGI requests
handled by a tab-local Werkzeug client. Build assets and dependencies are
served from the same origin; no API fetch is forwarded to a server.

The branch-only Pages workflow builds the existing frontend at a relative
base and packages Python source and JSON resources. The generated artifact
is published only after a real Chromium smoke test of the local capabilities,
vendor registry, synthetic FortiGate preview, Excel export and network guards.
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
