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

## AI Chat providers

Google Gemini remains the default. CTC Internal AI uses an approved OpenAI-compatible endpoint, with HTTPS preferred and required by default. It is disabled by default and is available only to loopback local web and authenticated desktop requests. Public and unauthenticated LAN lab hosting cannot activate it; a production intranet deployment would need separate authentication and authorization controls.

Run `Local Mode Web.bat --configure-ctc` once to enter the approved endpoint and model without editing JSON or rebuilding frontend assets. This command does not collect credentials or start a server. It writes the same configuration used by the EXE, and explicitly asks before replacing an existing file. Alternatively, for both Local Mode Web and the desktop EXE, IT can create `%LOCALAPPDATA%\FirewallMigrationTool\ai\provider.json` with the following private non-secret settings (environment variables in [the example](../../.env.example) take precedence):

```json
{"enabled": 1, "base_url": "https://approved-inference.example.invalid/api", "model": "approved-model-id", "timeout": 300}
```

The file is read by local mode only; public/LAN hosting cannot enable CTC by placing it there. Do not put any credential fields in this file. The backend verifies HTTPS certificates and rejects redirects. Do not put actual corporate endpoints in GitHub or the public installer; only approved private installer builds may include deployment metadata. Do not include credentials or customer data in any installer. For temporary authorized testing only, set `FWMIGRATE_AI_CTC_ALLOW_HTTP=1` in the local web or desktop process environment, or add `"allow_http": 1` to the shared local provider.json. HTTP is then allowed only for literal RFC1918 IPv4 destinations (10/8, 172.16/12, 192.168/16); no HTTP hostnames, public addresses or redirects are permitted. The UI warns that credentials and prompts are unencrypted in transit. Use only an approved test credential and non-sensitive synthetic data. Restore the setting to `0` when HTTPS is available. Public and LAN modes remain blocked even with this setting. Enter an authorized dedicated credential in AI Chat settings, test with a synthetic prompt, then save. On authenticated Windows desktop only, opt in to Remember on this device. Current-user DPAPI protects the credentials and selected provider in `%LOCALAPPDATA%\FirewallMigrationTool\ai\credentials.dat`; application updates do not replace this directory. Web credentials remain in bounded server session memory. Clearing a saved credential removes it from local storage. A remembered CTC credential is bound to its configured endpoint and model. There is no automatic fallback to Gemini. Structured summaries are redacted using the existing sanitizer, but review corporate data-sharing policy; arbitrary object names/comments may still contain confidential material.
