# Windows Server IIS Deployment (Static Web Edition)

The Static Web Edition runs entirely inside the engineer's browser (Edge or Chrome) via Pyodide/WebAssembly inside a dedicated Web Worker. Windows Server IIS serves only static files—no Python, Node.js, Docker, database, or background tasks are required on the server.

## Package Contents

`python browser-runtime/build.py --pack-zip` produces `FirewallMigrationTool-Web.zip` and `SHA256SUMS.txt`:

| Path | Cache Policy | Purpose |
| --- | --- | --- |
| `index.html` | `no-cache, must-revalidate` | Application entry point and CSP header |
| `version.json` | `no-cache, must-revalidate` | Build ID, Pyodide version, and per-tier hashes |
| `static-cache.js` | `no-cache, must-revalidate` | Optional per-tier immutable asset Service Worker |
| `web.config` | Server config | IIS MIME types, compression, cache and security headers |
| `assets/`, `fonts/` | `public, max-age=31536000, immutable` | Vite hashed JS, CSS, and font bundles |
| `runtime/pyodide-<ver>-<hash>/` | `public, max-age=31536000, immutable` | Versioned Pyodide WASM core and built wheels |
| `packages/core-<hash>.zip` | `public, max-age=31536000, immutable` | Core pure-Python dependencies including OpenPyXL |
| `engine/<hash>/` | `public, max-age=31536000, immutable` | Application engine (`application.zip`), worker, and adapters |

## Manual hosting (recommended)

Build the static ZIP locally from the repository root with `python browser-runtime/build.py --pack-zip --zip-out dist-release/FirewallMigrationTool-Web.zip`. The accompanying checksum is `SHA256SUMS.txt`. Automatic static ZIP publication is disabled during prototype development. Verify the ZIP with `Get-FileHash -Algorithm SHA256`, extract into a dedicated directory, and point an IIS static site or virtual directory at the directory containing `index.html`. Apply company HTTPS and access policies, then test preview and Excel export using synthetic data. For updates, back up the previous site and coordinate a maintenance window; engineers should finish work and reopen the application. Automated updates and custom deployment scripts are not required.

## Initial Server Setup (optional scripts)

Run from an elevated PowerShell prompt on Windows Server with IIS (`Web-Server`, `Web-Static-Content`, `Web-Stat-Compression`, and optionally `Web-Windows-Auth`) installed:

```powershell
.\scripts\deployment\windows-server\Setup-IIS.ps1 `
    -SiteName "FirewallMigrationTool" `
    -DeployRoot "C:\inetpub\fwmigrate" `
    -HttpsPort 443 `
    -HostName "fwmigrate.corp.example" `
    -EnableWindowsAuth
```

Bind your internal TLS certificate to the site in IIS Manager before opening it to engineers.

## Deploying a Release

```powershell
.\scripts\deployment\windows-server\Deploy.ps1 `
    -ZipPath "C:\releases\FirewallMigrationTool-Web.zip" `
    -SiteName "FirewallMigrationTool" `
    -DeployRoot "C:\inetpub\fwmigrate" `
    -HealthCheckUrl "https://fwmigrate.corp.example"
```

`Deploy.ps1` verifies `SHA256SUMS.txt` when present, extracts into a timestamped folder under `releases/`, validates required entry points, records the active release for rollback, switches the IIS site physical path, and verifies HTTP 200 for `index.html` and `version.json`.

## Rollback

```powershell
.\scripts\deployment\windows-server\Rollback.ps1 `
    -SiteName "FirewallMigrationTool" `
    -DeployRoot "C:\inetpub\fwmigrate" `
    -HealthCheckUrl "https://fwmigrate.corp.example"
```

## Security & Privacy

- Customer firewall configurations are processed strictly in browser memory inside the tab-local Web Worker.
- `0 bytes` of configuration content or generated reports are transmitted to IIS.
- `Reset Workspace` terminates and recreates the Web Worker to reclaim WebAssembly linear memory.
- Live device collection, active exposure probing, Ask AI, desktop updates, and TSF indexing are disabled/blocked in the static web runtime.
