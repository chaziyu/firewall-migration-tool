# Deployment Guide

## Public web / container

- Multi-stage Docker build:
  1. `frontend-builder` (`node:24.22.1-bookworm-slim`): runs `npm ci && npm run build` inside `src/frontend/`.
  2. `backend-builder` (`python:3.14-slim-bookworm`): installs the `fwmigrate` Python package (`pyproject.toml` restricts discovery under `src/` to `fwmigrate` / `fwmigrate.*` and bundles `analysis/maintenance/lifecycle_data/*.json`), builds native extensions with `scripts/build/build_native_exts.py`, and verifies native exports via `scripts/build/verify_native_runtime.py`.
  3. `runtime`: runs non-root user `10001`, verifies native extensions at container startup, and serves `fwmigrate.web:create_app()` via single-worker Gunicorn with `FWMIGRATE_WEB_MODE=public`.

See [environment configuration](../../.env.example), [Dockerfile](../../Dockerfile), [Gunicorn configuration](../../gunicorn.conf.py) and [Render configuration](../../render.yaml) for current settings. Public mode blocks live device operations.

## Local web

Run [Local Mode Web.bat](../../Local%20Mode%20Web.bat). It selects local mode, binds 127.0.0.1:5000, and opens the browser on readiness. Both web launchers share runtime preparation and frontend source fingerprints; missing or stale builds invoke npm, and --rebuild forces a rebuild. Start Local.bat is a local compatibility alias. See [development setup](../development/README.md).

## LAN hosting (Windows, optional)
Run [`LAN Hosting Web.bat`](../../LAN%20Hosting%20Web.bat) for temporary, isolated lab testing with **Waitress**. Both launchers share runtime and frontend build fingerprints; unchanged builds skip Node/npm, and `--rebuild` forces a frontend rebuild. `Start Local.bat` remains a compatibility alias for local mode.

- **Network & Host Allowlist**: Automatically detects active physical LAN IPv4 adapters (excluding VPN and virtual adapters by default), lets you choose an interface if multiple exist, asks the OS to assign a free TCP port, and opens the actual IP URL in your browser after readiness. No port or DNS prompt; the launcher allowlists the bound IP only. Proxy header trust remains disabled (internal Flask `TRUSTED_PROXY_FOR=0`, `TRUSTED_PROXY_PROTO=0`).
- **Authentication**: Explicit LAN lab mode has no login, even if hosted credentials exist in the environment. It binds only a specific private IPv4 address. Standard public hosting authentication is unchanged.
- **Server-Side Isolation**: Live Collection (`/api/collection/*`) and global session reset (`/api/session/reset`) are disabled (`403`) in LAN mode (`WEB_MODE=public`). Conservative process-local limits are applied initially (`4` Waitress threads, `2` concurrent API requests, `1` concurrent export, `1` concurrent TSF job, `4` analysis cache entries / `256 MB` / `1800s` TTL).
- **Lab-only warning**: Anyone able to reach the LAN listener can use it; HTTP does not encrypt uploads. Use synthetic configurations on an isolated lab network only. Do not use this unauthenticated launcher for production, customer data, or internet exposure.
- **Windows Firewall**: The web launchers never request administrator elevation or modify firewall policies automatically. If peers cannot connect, an administrator can allow the port **only** for approved internal subnets and `Private`/`Domain` profiles:

  ```powershell
  New-NetFirewallRule `
    -DisplayName "Firewall Tool LAN (example port)" `
    -Direction Inbound -Protocol TCP -LocalPort 52341 `
    -RemoteAddress 192.168.1.0/24 `
    -Profile Private,Domain -Action Allow
  ```

  Replace the example port with the actual port printed at startup. Remove temporary firewall rules after testing; the port may change at each launch.

- **Troubleshooting**:
  - **Port conflict**: LAN uses an OS-assigned available port. Local mode still uses port 5000; stop a conflicting local process if necessary.
  - **`400 Host is not allowed`**: Use the IP URL printed in the LAN console. The launcher does not configure mDNS or DNS.
  - **`429` busy responses**: Waitress concurrency, export, or TSF processing slots are saturated; wait for the `Retry-After` interval and retry.


## Desktop

Download the signed installer from [GitHub Releases](https://github.com/chaziyu/firewall-migration-tool/releases/latest). See [desktop architecture](../architecture/desktop.md) and [desktop release procedure](desktop_release.md) for building and publishing.
