# Deployment, Packaging & Architecture

Technical reference for architecture pipelines, Windows desktop packaging, hosted web deployment, environment variables, repository layout, and verification checks.

---

## Architecture Pipelines

Firewall Migration Tool analyzes firewall configurations while preserving vendor-specific source semantics—without forcing configurations through a vendor-neutral intermediate firewall model:

```text
Source reporting:  Vendor Source → Parser / Adapter → VendorConfig → Relationships / Transforms → DerivedViews → Validation → Web Preview / Excel
Live collection:   Device / Manager → Collector → Sanitized Vendor Source → Source Reporting
Migration plan:    VendorConfig → DerivedViews → Pair Requirements → Target Evidence / Decisions → Design Session → MigrationPlan → Reuse / Disposition → Renderer
```

### Technical Details

- **Vendor-native extraction & validation**: Preserves explicit source state (missing fields are never silently defaulted), resolves vendor-specific topology/references, and keeps unsupported configuration visible.
- **Excel profiles**: Exports vendor-native Excel workbooks using `fast` (default for most vendors) and `full` (default for PAN-OS) profiles.
- **AI Config Assistant (`gemini-flash-lite-latest`)**: Context-aware chat widget grounded in the active configuration summary with a **🔑 API Key Drawer** (keys are held strictly in per-session RAM; local `GEMINI_API_KEY` fallback applies only in loopback `local`/Desktop mode).
- **Automatic Desktop & Local Updates**: Sidebar update checker monitors GitHub Releases and automatically installs verified updates in Desktop/local mode (hidden in `public` cloud deployments).
- **Live source collection (`local` mode)**: Acquires sanitized configuration snapshots with explicit completeness states (`SUCCESS`, `PARTIAL`, `FAILED`), strict SSH `known_hosts` verification, and strict TLS verification (`REQUESTS_CA_BUNDLE` for private CAs).
- **Pair-specific migration exports**: Deterministic, dependency-aware planning using `CREATE`, `CONFIGURE`, `REUSE`, and `BLOCK` dispositions, HMAC-signed 24h web review approvals, and offline reviewed artifact bundles (`deployment_available=False` across all pairs; `fwmigrate deploy` and `fwmigrate commit` remain disabled).
- **Secret redaction**: Strips passwords, hashes, PSKs, private keys, API tokens, and sensitive SNMP communities across previews, snapshots, workbooks, reports, and logs.

---

## CLI Advanced Options

See `fwmigrate migrate --help` for full flags. Notable pair-specific options:

- `--target-device`, `--target-intent`, `--automation-mode`: Supported for `fortigate` → `palo_alto` only (`REVIEW_ONLY`, `STRICT_VERIFIED`, `VERIFIED_AND_DERIVED`, `ENGINEER_INTENT`).
- CLI planning does not require web design approval and outputs unapproved review material.

---

## Windows Desktop App & Installer

[`Build Desktop App.bat`](../Build%20Desktop%20App.bat) packages [`scripts/desktop_launcher.py`](../scripts/desktop_launcher.py) (Flask + `pywebview` + bundled frontend) as a standalone Windows desktop app:

```bat
"Build Desktop App.bat"            :: Builds --onedir bundle + dist\FirewallMigrationTool-Setup-<version>.exe
"Build Desktop App.bat" installer  :: Same as above (default)
```

- **Packaging modes**:
  - **Installer (`FirewallMigrationTool-Setup-<version>.exe`)**: Installs the `--onedir` app once so launches open immediately without unpacking to a temporary folder.
  - **Portable (`FirewallMigrationTool.exe`)**: Standalone single-file executable (`--onefile`) that requires no installation and unpacks its runtime bundle to `%TEMP%` on every launch.
- **Inno Setup requirement**: Installer builds use [Inno Setup 6](https://jrsoftware.org/isinfo.php) (`winget install JRSoftware.InnoSetup`) and [`scripts/installer/FirewallMigrationTool.iss`](../scripts/installer/FirewallMigrationTool.iss). Version is read from `pyproject.toml`.
- **Upgrading**: Run the new `FirewallMigrationTool-Setup-<version>.exe` directly over an existing installation—it upgrades in-place, closes any running instance, clears stale `_internal` files, and updates the Windows Apps & features entry.

---

## Hosted Web Deployment & Configuration

Build the frontend and run Gunicorn with the single-worker config ([`gunicorn.conf.py`](../gunicorn.conf.py), `workers = 1`, `threads = 4`, because sessions, rate limits, and concurrency semaphores are process-local):

```bash
cd src/frontend && npm ci && npm run build && cd ../..
PYTHONPATH=src gunicorn --config=gunicorn.conf.py --bind=0.0.0.0:5000 --timeout=120 "fwmigrate.web:create_app({'WEB_MODE': 'public'})"
```

- **`public` vs. `local` mode**: `create_app()` defaults to `public`, blocking live collection endpoints with HTTP 403. `local` mode requires loopback binding, loopback client address, and loopback `Host` header—never expose `local` mode behind a public proxy or tunnel.
- **Security controls**: Memory-only multipart uploads, XXE/DTD rejection on PAN-OS XML, restrictive CSP/security headers, `Origin`/`Sec-Fetch-Site` checks, IP rate limiting, and bounded request/export concurrency.

### Environment Variables

Starter template: [`.env.example`](../.env.example).

| Variable | Default | Description |
| :--- | :--- | :--- |
| `FWMIGRATE_WEB_MODE` | `public` | `public` blocks live device endpoints; `local` permits loopback-only collection. |
| `FWMIGRATE_WORKSPACE_SIGNING_KEY` | Ephemeral 32B | Stable >=32-byte secret preserving signed approval validity across restarts. |
| `FWMIGRATE_ALLOWED_HOSTS` | Loopback + `RENDER_EXTERNAL_HOSTNAME` | Comma-separated exact hostnames (no schemes/ports) accepted in `Host` headers. |
| `FWMIGRATE_TRUSTED_PROXY_FOR` | `0` | Trusted proxy count for `X-Forwarded-For` (`public` mode only). |
| `FWMIGRATE_TRUSTED_PROXY_PROTO` | `0` | Trusted proxy count for `X-Forwarded-Proto` (`public` mode only). |
| `FWMIGRATE_API_RATE_LIMIT_PER_MINUTE` | `30` | Max API POST requests per minute per IP (HTTP 429 `rate_limit_exceeded`). |
| `FWMIGRATE_MAX_CONCURRENT_REQUESTS` | `2` | Max concurrent active API POST requests (HTTP 429 `server_busy`). |
| `FWMIGRATE_MAX_CONCURRENT_EXPORTS` | `2` | Max concurrent Excel workbook generations/streams (HTTP 429 `export_busy`). |
| `FWMIGRATE_FRONTEND_DIST_DIR` | `src/frontend/dist` | Override directory for the built React frontend. |
| `FWMIGRATE_REQUIRE_WEB_AUTH` | `false` | Require `FWMIGRATE_WEB_PASSWORD` at startup (`1`/`true`/`yes`/`on`). |
| `FWMIGRATE_WEB_USERNAME` | `fwmigrate` | HTTP Basic Auth username when `FWMIGRATE_WEB_PASSWORD` is configured. |
| `FWMIGRATE_WEB_PASSWORD` | Unset | Enables HTTP Basic Auth across web routes when set. |
| `REQUESTS_CA_BUNDLE` | System / certifi | PEM CA bundle path for private CAs during FMC and Check Point HTTPS collection. |
| `GEMINI_API_KEY` | Unset | Default Gemini API key for direct `local`/Desktop loopback sessions only (`public` visitors use per-session RAM keys via the UI). |
| `FWMIGRATE_GITHUB_REPO` | `chaziyu/firewall-migration-tool` | Override GitHub repository (`owner/repo`) queried by the desktop/local update checker. |

---

## Project Structure & Verification

```text
src/
├── fwmigrate/
│   ├── collection/       Live source acquisition & snapshot sanitization
│   ├── extraction/       Shared extraction evidence and accounting utilities
│   ├── source_reporting/ Source-report orchestration and contracts
│   ├── vendors/          Vendor-owned parsing, models, transforms, validation, Excel
│   ├── conversion/       Directional pair-specific migration planners and renderers
│   ├── web.py            Flask app factory, auth, security headers, route registration
│   ├── web_api/          Source, migration pair, and conversion HTTP route modules
│   ├── web_support/      Request controls, artifact signing, public errors, frontend serving
│   └── main.py           CLI entry point (`fwmigrate`)
└── frontend/             React/Vite presentation client (`src/` and built `dist/`)
documentation/
├── migration-support-matrix.md                Authoritative pair capabilities, limits, and CLI usage
├── deployment-and-architecture.md             Deployment, packaging, env vars, and architecture details
└── official-cli-references-selected version/  Pinned official vendor CLI/API syntax references
scripts/                  Desktop launcher (`desktop_launcher.py`), Inno Setup script (`installer/`), benchmarks, and Playwright scripts (`browser/`)
tests/                    Domain-mirrored test suites (`architecture/`, `collection/`, `conversion/`, `source_reporting/`, `vendors/`, `web/`, `fixtures/`)
AGENTS.md                 Mandatory architecture boundaries and contributor rules
```

### Running Checks

```bash
# Python compile, lint, and tests
python -m compileall -q src tests scripts
ruff check src tests scripts
python -m pytest -q

# Frontend tests, lint, and production build
cd src/frontend
npm ci
npm test
npm run lint
npm run build
```

See [`AGENTS.md`](../AGENTS.md) and [`src/fwmigrate/conversion/README.md`](../src/fwmigrate/conversion/README.md) for architectural constraints and contributor guidelines.
