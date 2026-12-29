# Firewall Migration Tool

Inspect firewall configurations, troubleshoot network and security settings, export vendor-native reports, collect live configuration snapshots, and plan cross-vendor migrations.

Two supported deployment editions: Windows Desktop and browser-local Static Web. A loopback development launcher and CLI remain available from source.

**[Open Static Web](https://firewall-migration-tool.23120943.workers.dev/)** · **[Download Windows Installer v0.0.1 (Cloudflare)](https://firewall-migration-tool-cloudflare.23120943.workers.dev/v0.0.1/FirewallMigrationTool-Setup-0.0.1.exe)** · **[GitHub Releases](https://github.com/chaziyu/firewall-migration-tool/releases/latest)** · **[Documentation](docs/README.md)**

## Features

- **Configuration Report** — Upload a configuration or sanitized snapshot, inspect objects, policies, interfaces, topology and validation findings, and export an Excel workbook. Unsupported source syntax remains visible.
- **Live Collection** — Collect sanitized snapshots from supported devices and managers over SSH or HTTPS in local or desktop mode.
- **Convert Configurations** — Select source and target, review mappings and conversion decisions, approve the plan, and download offline migration artifacts. Export filtered review records as CSV before or after generation.
- **Palo Alto TSF Explorer** — Browse PAN-OS technical support archives, search logs, and inspect health and diagnostic findings.
- **Config Sanitizer** — Three presets: Secrets (credentials/keys), Identity (supported names, identifiers and comments; no IP remapping), and Full (Identity plus supported public/private IPv4 remapping). Optional customer/site keywords are available for Identity and Full. Review output before sharing; IPv6 and arbitrary object names are not comprehensively anonymized. Existing API Full-mode options remain compatible.
- **AI Config Assistant** — Ask configuration questions and review findings using the configured CTC Internal AI provider in approved local/desktop environments.

## Quick Start

### Static Web

For local Static Web testing on Windows, run [Run Static Web.bat](Run%20Static%20Web.bat). It prepares dependencies, reuses verified WASM wheels from the local cache or GitHub CI, dispatches a remote WASM build when necessary, and starts a loopback static server. GitHub authorization is requested only on a wheel-cache miss; use `--wsl` for optional local compilation, `--build-only` to package without serving, `--test` for WASM tooling, transport and edge tests before launch, `--test-only` to run only those tests, or `--fast` to serve the previous completed build.

Open the [Cloudflare application](https://firewall-migration-tool.23120943.workers.dev/). Access is restricted to Malaysian IP geolocation, without user authentication. Python runs in a browser worker; no separate migration server is required. The build is intended for synthetic testing and has browser-specific memory limits. PAN-OS TSF Explorer and supported offline FMC and Check Point backup imports are available, subject to archive-format and browser memory limits. AI (including CTC AI), live device collection and desktop update checks are unavailable. To use CTC AI, download the Windows desktop app or run Local Mode Web.bat, connect to CTC LAN/VPN and import your approved provider JSON in Ask AI. Check the sidebar build identifier against the latest successful Cloudflare deployment; a failed build leaves the previous version online. See the [browser runtime guide](browser-runtime/README.md) for supported workflows and limitations.

### Windows Desktop

Download and run the [Windows installer v0.0.1 via Cloudflare](https://firewall-migration-tool-cloudflare.23120943.workers.dev/v0.0.1/FirewallMigrationTool-Setup-0.0.1.exe). This mirror proxies the versioned GitHub release asset and may improve download performance depending on network conditions. For the latest release, checksum files, or a direct-download fallback, visit [GitHub Releases](https://github.com/chaziyu/firewall-migration-tool/releases/latest). No separate Python or Node.js installation is required. Configuration processing runs locally and the application supports update checks.

### Local development from source

Clone the repository and run [Local Mode Web.bat](Local%20Mode%20Web.bat) on Windows.

```powershell
git clone https://github.com/chaziyu/firewall-migration-tool.git
cd firewall-migration-tool
& '.\Local Mode Web.bat'
```

The launcher prepares the isolated Python environment, installs backend dependencies, builds the frontend only when missing or stale (use `--rebuild` to force it). It accepts `--fast` to reuse a prepared runtime and frontend without content fingerprint checks; use normal startup after source or dependency changes, and opens the local workspace at http://127.0.0.1:5000. See the [development guide](docs/development/README.md) for prerequisites and CLI/developer workflows.

## Supported Vendors

| Vendor | Configuration input | Live collection (local / desktop) |
| --- | --- | --- |
| Fortinet FortiGate | .conf, .cfg | — |
| Palo Alto PAN-OS | .xml | — |
| Cisco ASA | .cfg, .txt, .conf | SSH |
| Cisco FTD | .cfg, .txt, .conf, .json | FMC / FDM HTTPS API |
| Juniper SRX | .set, .txt, .conf | SSH |
| Check Point R81 | .json, .txt, .cfg | Management API |

PAN-OS TSF Explorer accepts .tgz and .zip archives. Experimental archive readers in Desktop and Static Web also support FMC .tar backups and Check Point native .tgz/.tar.gz backups. Archive coverage is partial and format-dependent; do not treat a backup report as verified live configuration.

## Supported Migration Pairs

| Source | Supported targets and output formats |
| --- | --- |
| FortiGate | Palo Alto PAN-OS (.set) |
| Palo Alto PAN-OS | FortiGate (.conf) |
| Cisco ASA | FortiGate (.conf), Palo Alto PAN-OS (.set) |
| Check Point R81 | Palo Alto PAN-OS (.set), FortiGate (.conf) |

Conversion destinations are FortiGate and PAN-OS only. Cisco ASA and Check Point remain migration sources; Juniper SRX and Cisco FTD remain configuration readers.

All six directional migration pairs produce reviewed offline exports only in the shared application; this is not a claim that every pair has been validated in the experimental browser runtime. Supported versions, coverage and manual activation requirements vary by pair. See [migration documentation](docs/architecture/migration.md) and the [conversion guide](src/fwmigrate/conversion/README.md).

## Security & Limitations

- Static Web does not permit live device collection. Desktop and loopback development retain authorized local collection.
- Prefer local or desktop processing for sensitive configurations. Use sanitized inputs when sharing data.
- AI assistant requests may send supplied context to the external API provider; review its data-handling requirements before submitting sensitive information.
- The development server accepts loopback HTTP only. LAN/public Python hosting is not supported.
- Migration artifacts are not a guarantee of equivalent device behavior. Review findings, unresolved references and unsupported settings; back up the target, validate and apply artifacts manually.

## Documentation

| Topic | Guide |
| --- | --- |
| All documentation | [Documentation index](docs/README.md) |
| Development and verification | [Development](docs/development/README.md) · [Testing](docs/development/testing.md) |
| Hosting and releases | [Deployment](docs/deployment/README.md) · [Browser runtime](browser-runtime/README.md) · [Desktop release](docs/deployment/desktop_release.md) |
| Contributor and agent rules | [AGENTS.md](AGENTS.md) |
| Environment settings | [.env.example](.env.example) |

### Local CI

Run `Run Local CI.bat` before pushing changes. Choose quick, full regression or an individual scope; use `--scope full` for noninteractive execution. Reports (`Local CI Results - *.txt`) contain command output and failure summaries. Desktop and performance scopes are optional; `all` includes them. See the [development guide](docs/development/README.md).
