# Deployment Guide

## Public web / container

- Multi-stage Docker build:
  1. `frontend-builder` (`node:24.22.1-bookworm-slim`): runs `npm ci && npm run build` inside `src/frontend/`.
  2. `backend-builder` (`python:3.14-slim-bookworm`): installs the `fwmigrate` Python package (`pyproject.toml` restricts discovery under `src/` to `fwmigrate` / `fwmigrate.*` and bundles `analysis/maintenance/lifecycle_data/*.json`), builds native extensions with `scripts/build/build_native_exts.py`, and verifies native exports via `scripts/build/verify_native_runtime.py`.
  3. `runtime`: runs non-root user `10001`, verifies native extensions at container startup, and serves `fwmigrate.web:create_app()` via single-worker Gunicorn with `FWMIGRATE_WEB_MODE=public`.

See [environment configuration](../../.env.example), [Dockerfile](../../Dockerfile), [Gunicorn configuration](../../gunicorn.conf.py) and [Render configuration](../../render.yaml) for current settings. Public mode blocks live device operations.

## Local web

Run [Start Local.bat](../../Start%20Local.bat) and select Local Mode (default). The local launcher selects local mode automatically and binds to loopback. Use [development setup](../development/README.md) for source prerequisites.

## LAN hosting (Windows, optional)
Run [`Start Local.bat`](../../Start%20Local.bat) and select `[2] LAN Hosting Mode` (or press `Enter` for default Local Mode) to share the web workspace on a trusted internal network using **Waitress**:

- **Network & Host Allowlist**: Automatically detects active physical LAN IPv4 adapters (excluding VPN and virtual adapters by default), lets you choose an interface if multiple exist, optionally accepts an internal DNS hostname, and populates `FWMIGRATE_ALLOWED_HOSTS` with approved IPs/hostnames. Proxy header trust remains disabled (`FWMIGRATE_TRUSTED_PROXY_FOR=0`, `FWMIGRATE_TRUSTED_PROXY_PROTO=0`).
- **Authentication (Fail-Closed)**: Shared LAN mode enforces HTTP Basic Authentication (`FWMIGRATE_REQUIRE_WEB_AUTH=1`) via `FWMIGRATE_WEB_USERNAME` and `FWMIGRATE_WEB_PASSWORD` and refuses to start if no password is configured.
- **Server-Side Isolation**: Live Collection (`/api/collection/*`) and global session reset (`/api/session/reset`) are disabled (`403`) in LAN mode (`FWMIGRATE_WEB_MODE=public`; internal Flask `WEB_MODE`). Conservative process-local limits are applied initially (`4` Waitress threads, `2` concurrent API requests, `1` concurrent export, `1` concurrent TSF job, `4` analysis cache entries / `256 MB` / `1800s` TTL).
- **HTTPS Requirement**: Plain HTTP Basic Auth does **not** encrypt credentials or uploaded configurations in transit. Use plain HTTP only for isolated testing with synthetic configurations; place a trusted internal HTTPS reverse proxy in front of Waitress before handling real customer configurations or credentials.
- **Windows Firewall**: `Start Local.bat` never requests administrator elevation or modifies firewall policies automatically. If peers cannot connect, an administrator can allow the port **only** for approved internal subnets and `Private`/`Domain` profiles:

  ```powershell
  New-NetFirewallRule `
    -DisplayName "Firewall Migration Tool LAN (5000)" `
    -Direction Inbound -Protocol TCP -LocalPort 5000 `
    -RemoteAddress 192.168.1.0/24 `
    -Profile Private,Domain -Action Allow
  ```

- **Troubleshooting**:
  - **Port conflict**: Choose a different port at the prompt or stop the process holding port `5000`.
  - **`400 Host is not allowed`**: Access the server only via the bound LAN IP, Windows hostname, or configured internal DNS hostname.
  - **`429` busy responses**: Waitress concurrency, export, or TSF processing slots are saturated; wait for the `Retry-After` interval and retry.


## Desktop

Download the signed installer from [GitHub Releases](https://github.com/chaziyu/firewall-migration-tool/releases/latest). See [desktop architecture](../architecture/desktop.md) and [desktop release procedure](desktop_release.md) for building and publishing.
