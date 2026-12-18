# Deployment Guide

## Public web / container

- Multi-stage Docker build:
  1. `frontend-builder` (`node:24.22.1-bookworm-slim`): runs `npm ci && npm run build` inside `src/frontend/`.
  2. `backend-builder` (`python:3.14-slim-bookworm`): installs the `fwmigrate` Python package (`pyproject.toml` restricts discovery under `src/` to `fwmigrate` / `fwmigrate.*` and bundles `analysis/maintenance/lifecycle_data/*.json`), builds native extensions with `scripts/build/build_native_exts.py`, and verifies native exports via `scripts/build/verify_native_runtime.py`.
  3. `runtime`: runs non-root user `10001`, verifies native extensions at container startup, and serves `fwmigrate.web:create_app()` via single-worker Gunicorn with `FWMIGRATE_WEB_MODE=public`.

See [environment configuration](../../.env.example), [Dockerfile](../../Dockerfile), [Gunicorn configuration](../../gunicorn.conf.py) and [Render configuration](../../render.yaml) for current settings. Public mode blocks live device operations.

## Experimental browser-local web / GitHub Pages

The [Pages application](https://chaziyu.github.io/firewall-migration-tool/) serves static React and Python WASM assets. Configuration processing uses a dedicated browser worker and the existing Flask application through a tab-local WSGI adapter, rather than a hosted Python process.

This is an additional experimental packaging target on the feature branch. Use synthetic inputs; there is no server authentication or validated customer-use guarantee. Live device collection, active exposure probing, TSF, Gemini and native update operations are blocked. CTC AI can be provisioned explicitly for browser-only synthetic testing; it requires company-approved inference credentials, an accessible private API, browser permission and CORS support. HTTP leaves credentials and prompts unencrypted. See the browser runtime guide for setup. A refresh starts a new Python runtime. Browser cache and memory limits differ from native deployment.

See the [browser runtime guide](../../browser-runtime/README.md) for Pages source and environment settings, local build steps, security boundaries, memory limits, cache policy, verification and troubleshooting. The last successful deployment remains live if a subsequent build fails.

## Local web

Run [Local Mode Web.bat](../../Local%20Mode%20Web.bat). It selects local mode, binds 127.0.0.1:5000, and opens the browser on readiness. Both web launchers share runtime preparation and frontend source fingerprints; missing or stale builds invoke npm, and --rebuild forces a rebuild. Start Local.bat is a local compatibility alias. See [development setup](../development/README.md).

## LAN hosting (Windows, optional)
Double-click [`LAN Hosting CTC Test.bat`](../../LAN%20Hosting%20CTC%20Test.bat) for temporary, isolated lab testing with **Waitress** and automatic CTC AI test authorization. Both launchers share runtime and frontend build fingerprints; unchanged builds skip Node/npm, and `--rebuild` forces a frontend rebuild. `Start Local.bat` remains a compatibility alias for local mode.

- **Network & Host Allowlist**: Automatically detects active physical LAN IPv4 adapters (excluding VPN and virtual adapters by default), lets you choose an interface if multiple exist, asks the OS to assign a free TCP port, and opens the actual IP URL in your browser after readiness. No port or DNS prompt; the launcher allowlists the bound IP only. Proxy header trust remains disabled (internal Flask `TRUSTED_PROXY_FOR=0`, `TRUSTED_PROXY_PROTO=0`).
- **Authentication**: Explicit LAN lab mode has no login, even if hosted credentials exist in the environment. It binds only a specific private IPv4 address. Standard public hosting authentication is unchanged.
- **Server-Side Isolation**: Live Collection (`/api/collection/*`) and global session reset (`/api/session/reset`) are disabled (`403`) in LAN mode (`WEB_MODE=public`). Conservative process-local limits are applied initially (`4` Waitress threads, `2` concurrent API requests in ordinary LAN mode; CTC test launcher defaults to `8` threads, `4` general API requests and `3` separate AI requests; `1` concurrent export, `1` concurrent TSF job, `4` analysis cache entries / `256 MB` / `1800s` TTL).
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

Chat history is bounded to 20 recent messages in server memory. Closing and reopening Config Assistant or refreshing a restored workspace retrieves history only for the same source digest, evidence identity, vendor and filename. Explicit workspace reset, new upload/live collection, New chat, or provider changes clear the conversation without deleting provider credentials. Browser shutdown cannot reliably notify the server; inactive sessions expire after 30 minutes, and desktop/server shutdown discards in-memory history. Legacy previews without a stable source identity do not restore history on reopening. No conversation is persisted to disk.

Google Gemini remains the default in server and native modes. CTC Internal AI is an optional OpenAI-compatible inference provider for authenticated desktop and Local Mode Web on Windows. Public server and ordinary unauthenticated LAN lab deployments cannot import or use it. Explicit LAN CTC test and experimental browser-only CTC test modes are separate, isolated test paths. See the [browser runtime guide](../../browser-runtime/README.md) for the browser test.

### Temporary LAN CTC testing

Double-click `LAN Hosting CTC Test.bat`; no startup arguments are needed. Use `--fast` only to reuse prepared builds, or `--rebuild` to force a frontend rebuild. The launcher opens a host-authorized browser and prints a separate private tester link with a process-bound bearer capability in the URL fragment. Share only the tester link with approved testers; never share the host management capability. All chat endpoints require one of these capabilities. Import an approved test JSON once in the host browser; authorized testers can refresh or reopen Config Assistant to use the shared server-memory provider. Only the host can replace or remove it. Each browser has independent conversation and configuration context. The provider never reads Windows DPAPI credentials, local provider files or provider environment overrides. Removing or replacing the profile invalidates prior session context on the next request; in-flight requests may finish using their original snapshot. Restarting invalidates both links and discards the profile. Three concurrent AI requests use a separate budget from ordinary API processing; excess requests receive HTTP 429 and must retry. Actual inference capacity depends on the upstream gateway. The existing private IPv4 endpoint validation, HTTPS verification, and explicit upstream HTTP opt-in still apply. The browser-to-LAN-server HTTP connection is unencrypted regardless of upstream HTTPS. Never use production tokens or customer configurations, and never expose the server outside an isolated approved lab. Ordinary LAN hosting without AI test authorization remains available through the existing CLI (`serve --lan --host <private-ip>`). Public hosting, local web and desktop behaviour are unchanged. Live collection and global reset remain blocked.

### Department provisioning (recommended)

Keep one complete provisioning JSON in an approved department-restricted company location. Use a dedicated, revocable inference-only token approved for distribution. This is a synthetic example, not a live configuration:

```json
{
  "schema_version": 1,
  "provider": "ctc",
  "enabled": 1,
  "base_url": "https://10.0.0.5/api",
  "model": "approved-model-id",
  "api_key": "REPLACE_WITH_APPROVED_DEDICATED_TOKEN",
  "timeout": 300,
  "allow_http": 0
}
```

1. Launch the standard desktop EXE or open the browser automatically launched by Local Mode Web.bat. No separate private installer is needed.
2. Open AI Chat settings, select CTC Internal AI and import the JSON (maximum 16 KiB). Confirm the displayed destination and model; never import a file from an untrusted source.
3. Test connection using the synthetic prompt, then use only data permitted by corporate policy. The imported configuration and token are automatically stored in one atomic current-user DPAPI-encrypted record at `%LOCALAPPDATA%\FirewallMigrationTool\ai\credentials.dat`. Neither the original JSON nor plaintext token is written by the application. The downloaded file remains outside the application's control; delete local plaintext copies in accordance with company policy.
4. Reopen the EXE or restart Local Mode Web to restore the profile under the same Windows account. Import a replacement for token rotation or endpoint changes; use Remove provider to delete the imported profile and token. Existing legacy provider.json metadata may remain; remove it manually if no longer needed.

The browser launched by Local Mode Web receives a fresh process-bound capability in the URL fragment, removes it from the address bar and keeps it in tab session storage. AI endpoints require that capability (or native desktop authentication); ordinary loopback access is insufficient to unlock DPAPI credentials. Refreshing the launched tab is supported. Opening a separate tab manually, or navigating directly to the API, may require restarting the BAT to obtain a fresh authorized tab. The raw loopback CLI without the launcher does not support persistent credentials/import.

### Transport and overrides

Imports permit only literal RFC1918 IPv4 endpoints; hostname-based imports require a future managed allowlist or signature policy. HTTPS certificate verification is mandatory unless `allow_http: 1` explicitly enables temporary private-network HTTP testing. No redirects or inherited proxies are accepted. HTTP exposes tokens and prompts in transit; use only approved test credentials and non-sensitive synthetic data. Department sharing access does not revoke downloaded copies or tokens; revoke tokens at the inference service.

Legacy non-secret `%LOCALAPPDATA%\FirewallMigrationTool\ai\provider.json` is still supported as a fallback. Environment variables from [the example](../../.env.example) are optional explicit overrides, not automatically loaded from .env. Conflicting overrides reject import; saved tokens are bound to endpoint and model. No automatic Gemini fallback. Structured summaries use existing redaction but arbitrary names/comments may still be confidential. Never commit real provisioning JSON, credentials or customer data to GitHub or include them in an installer.
