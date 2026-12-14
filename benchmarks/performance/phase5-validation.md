# Phase 5 — Validation and release acceptance

## Passed

- Full Python suite: 1,817 passed, 1 skipped, 21 subtests. After adding the Phase 5 cache-equivalence case, the focused Phase 5 suite passed 225 tests.
- Python `compileall` and Ruff passed across `src`, `tests`, and `scripts`.
- Frontend suite: 206 passed. ESLint and the Vite production build passed. The test runner printed a nonfatal WebSocket port 24678 in-use warning.
- The collection-preview handler now captures its nullable preview before use, and its source-level regression assertion was updated to match the guard.
- Local Flask/Werkzeug smoke: loopback `GET /api/vendors` returned HTTP 200 with six vendor options; the server shut down cleanly.
- Both staged desktop variants returned HTTP 200 for the synthetic FortiGate preview in the Phase 4 first-operation benchmark. The package builds verified their staged native extensions.
- The isolated native installer acceptance passed all 18 required outcomes for both PyInstaller and Nuitka. It covered install/uninstall, healthy signed update, invalid signature and tampering rejection, interrupted-update recovery, failed-health rollback, registered-version restoration, relaunch/API readiness, native verifier negative cases, and WebView profile cleanup. The evidence validator passed for both runs, and cleanup status is `cleaned`.
- The freshly built frontend was also exercised in two WebView startup/profile-cleanup runs per backend variant. Each run deleted both temporary profiles with no cleanup timeout.
- Full A/B/C installer lifecycle runs used the saved Phase 4 backend stages; current frontend assets were overlaid only for the additional WebView smoke runs.
- The existing 0.0.24 installation registration remained unchanged. No acceptance app or updater process remained after cleanup.

## Not run

- Production Docker/Gunicorn deployment validation was unavailable because the Docker CLI is not present on this host. Local Flask and packaged Waitress paths were exercised.
- No live firewall appliance was contacted; runtime preview used a synthetic fixture.

## Gate status

Desktop regression, security, and isolated installer/update checks passed. Phase 5 is not a complete deployment-matrix pass until the production Docker/Gunicorn environment is validated. The Phase 4 provisional startup targets also remain unmet: PyInstaller improved native first paint by 11% and capabilities readiness by 4%, and the saved baseline has no first-preview measurement.

Evidence: `phase5-pyinstaller-acceptance/4F340A42-695D-4C4C-8231-6395AD3A035D.json`, `phase5-nuitka-acceptance/C003D711-F3E6-4070-BA95-9B1D056145C2.json`, `phase5-pyinstaller-current-ui/18B3F490-FD82-4BAA-872F-02BB7D4B18D5.json`, and `phase5-nuitka-current-ui/3F9B9448-9E90-4D2A-ADE4-F17F642ABD32.json`.
