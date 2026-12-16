# Firewall Migration Tool

Inspect firewall configurations, export vendor-native Excel reports, collect snapshots from live devices, and plan directional vendor migrations—via Web UI, Windows Desktop App, or CLI.

**Live Web App:** **[Firewall Migration Tool](https://firewall-migration-tool.onrender.com/)**  
**Windows Desktop App:** **[Download Latest Windows Installer (`.exe`)](https://github.com/chaziyu/firewall-migration-tool/releases/latest)**

---

## Core Functions

- **Source Analysis & Excel Reports**: Parse configurations, validate object references and topology, and export structured Excel workbooks while keeping unsupported syntax visible.
- **Palo Alto TSF Explorer**: Inspect PAN-OS Tech Support File (TSF) archives with archive browsing, search, health checks, and log analysis.
- **Config Sanitizer**: Redact credentials, keys, IP addresses, and sensitive identifiers from firewall configurations for safe sharing.
- **Live Collection (`local` / Desktop mode)**: Pull sanitized configuration snapshots directly from Cisco ASA, Cisco FTD, Juniper SRX, and Check Point devices/managers.
- **Convert Configurations**: Generate reviewed target configurations, coverage reports, and downloadable artifact bundles across 14 directional vendor pairs.
- **AI Config Assistant**: Built-in assistant for configuration Q&A and review (bring your own Gemini API key).

---

## Quickstart

### 1. Online Web App (No Install)
Open **[Firewall Migration Tool](https://firewall-migration-tool.onrender.com/)** in your browser. Uploaded files are processed in ephemeral session memory only. To use the AI Config Assistant, click the **🔑 key icon** in the chatbox header to enter your Gemini API key.

### 2. Windows Desktop App (`.exe`)
Download **`FirewallMigrationTool-Setup-<version>.exe`** from **[GitHub Releases](https://github.com/chaziyu/firewall-migration-tool/releases/latest)**. Runs locally in a native window with zero Python/Node setup, saves Excel exports directly to **Downloads**, and checks for updates automatically.

### 3. Run Locally from Source (Windows)
Clone the repository and run [`Local Mode Web.bat`](Local%20Mode%20Web.bat):

```bash
git clone https://github.com/chaziyu/firewall-migration-tool.git
cd firewall-migration-tool
```

[`Local Mode Web.bat`](Local%20Mode%20Web.bat) automatically provisions an isolated **Python 3.14** runtime via `uv` (inside `.tools/`, `.python/`, and `.venv/`), installs backend dependencies, builds the frontend only when missing or stale (requires **Node.js `>=24.22.1`** when rebuilding), and launches `http://127.0.0.1:5000`.

### 4. LAN Hosting Mode (Windows, Optional)
Run [`LAN Hosting Web.bat`](LAN%20Hosting%20Web.bat) for temporary, isolated lab testing with **Waitress**. Both launchers share runtime and frontend build fingerprints; unchanged builds skip Node/npm, and `--rebuild` forces a frontend rebuild. `Start Local.bat` remains a compatibility alias for local mode.

- **Network & Host Allowlist**: Automatically detects active physical LAN IPv4 adapters (excluding VPN and virtual adapters by default), lets you choose an interface if multiple exist, asks the OS to assign a free TCP port, and opens the actual IP URL in your browser after readiness. No port or DNS prompt; the launcher allowlists the bound IP only. Proxy header trust remains disabled (`TRUSTED_PROXY_FOR=0`, `TRUSTED_PROXY_PROTO=0`).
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

---

## How to Use

### Web Workspace (`http://127.0.0.1:5000`)

- **Configuration Report**: Upload a firewall config or sanitized snapshot to inspect parsed objects, review validation findings, and download an Excel workbook.
- **Live Collection** *(local / Desktop mode only)*: Connect via SSH or HTTPS API to capture a sanitized snapshot directly from a device or manager.
- **Convert Configurations**: Follow the 4-stage flow (**Source → Target setup → Review conversion → Download**) to map zones/interfaces, review dispositions, approve, and download the output bundle.

---

## Supported Vendors & Migration Pairs

### Source Reporting & Live Collection (6 Vendors)

| Vendor | ID | Accepted Input | Live Collection (`local` mode) |
| :--- | :--- | :--- | :--- |
| **Fortinet FortiGate** | `fortigate` | `.conf`, `.cfg` | — |
| **Cisco ASA** | `cisco_asa` | `.cfg`, `.txt`, `.conf` | SSH |
| **Cisco FTD** | `cisco_ftd` | `.cfg`, `.txt`, `.conf`, `.json` | FMC REST API |
| **Juniper SRX** | `juniper_srx` | `.set`, `.txt`, `.conf` | SSH |
| **Check Point R81** | `checkpoint` | `.json`, `.txt`, `.cfg` | Management API |
| **Palo Alto PAN-OS** | `palo_alto` | `.xml` (TSF Explorer: `.tgz`, `.zip`) | — |

### Directional Migration Pairs (14 Offline Exports)

| Source Vendor | Supported Targets & Output Formats |
| :--- | :--- |
| **FortiGate** | Palo Alto PAN-OS (`.set`), Cisco ASA (`.cfg`), Juniper SRX (`.set`), Check Point R81 (`.json` / `.sh` / `.clish`) |
| **Palo Alto PAN-OS** | FortiGate (`.conf`), Juniper SRX (`.set`), Cisco ASA (`.cfg`), Check Point R81 (`.json` / `.sh` / `.clish`), Cisco FTD (`.json` / `.sh` / `.txt`) |
| **Cisco ASA** | FortiGate (`.conf`), Palo Alto PAN-OS (`.set`), Cisco FTD (`.json` / `.sh` / `.txt`) |
| **Check Point R81** | Palo Alto PAN-OS (`.set`), FortiGate (`.conf`) |

All pairs produce offline, reviewed exports only (`deployment_available=False`). See [`docs/architecture/migration_pipeline.md`](docs/architecture/migration_pipeline.md) and [`src/fwmigrate/conversion/README.md`](src/fwmigrate/conversion/README.md) for architecture, pair capabilities, and artifact rules.

---

## Documentation & Development

### Windows Desktop Build

- Run `Build Desktop App.bat fast` for an incremental local build or `Build Desktop App.bat release` for a clean release build.
- Both modes compile selected Python hotspots with Nuitka, package the backend with PyInstaller, compile the native WebView2 launcher, and create the Inno Setup installer.
- Release signing uses configured credentials. Local builds do not require the GitHub manifest signing key.

- **Architecture & reference docs**: [`docs/architecture/backend.md`](docs/architecture/backend.md), [`docs/architecture/frontend.md`](docs/architecture/frontend.md), [`docs/architecture/desktop.md`](docs/architecture/desktop.md), and [`docs/references/vendor/`](docs/references/vendor/)
- **Development, deployment & testing**: [`docs/development/README.md`](docs/development/README.md), [`docs/deployment/README.md`](docs/deployment/README.md), and [`docs/testing/README.md`](docs/testing/README.md)
- **Environment & runtime configuration**: [`.env.example`](.env.example)
- **Contributor rules & architecture boundaries**: [`AGENTS.md`](AGENTS.md) and [`src/fwmigrate/conversion/README.md`](src/fwmigrate/conversion/README.md)
