# Firewall Migration Tool

Inspect firewall configurations, troubleshoot network and security settings, export vendor-native reports, collect live configuration snapshots, and plan cross-vendor migrations.

Available as a server-hosted web application, Windows desktop application, CLI, and experimental browser-local web application.

**[Open Web App](https://firewall-migration-tool.onrender.com/)** · **[Browser-local Web (experimental)](https://chaziyu.github.io/firewall-migration-tool/)** · **[Download Windows Installer](https://github.com/chaziyu/firewall-migration-tool/releases/latest)** · **[Documentation](docs/README.md)**

## Features

- **Configuration Report** — Upload a configuration or sanitized snapshot, inspect objects, policies, interfaces, topology and validation findings, and export an Excel workbook. Unsupported source syntax remains visible.
- **Live Collection** — Collect sanitized snapshots from supported devices and managers over SSH or HTTPS in local or desktop mode.
- **Convert Configurations** — Select source and target, review mappings and conversion decisions, approve the plan, and download offline migration artifacts. Export filtered review records as CSV before or after generation.
- **Palo Alto TSF Explorer** — Browse PAN-OS technical support archives, search logs, and inspect health and diagnostic findings.
- **Config Sanitizer** — Three presets: Secrets (credentials/keys), Identity (supported names, identifiers and comments; no IP remapping), and Full (Identity plus supported public/private IPv4 remapping). Optional customer/site keywords are available for Identity and Full. Review output before sharing; IPv6 and arbitrary object names are not comprehensively anonymized. Existing API Full-mode options remain compatible.
- **AI Config Assistant** — Ask configuration questions and review findings using your own Gemini API key or, in approved local/desktop environments, a configured CTC Internal AI provider.

## Quick Start

### Online Web

Open the [web application](https://firewall-migration-tool.onrender.com/) in a browser. No installation is required. Live device collection is unavailable in public mode.

### Browser-local Web (experimental)

Open the [GitHub Pages application](https://chaziyu.github.io/firewall-migration-tool/). Python runs in a browser worker; no separate migration server is required. The build is intended for synthetic testing and has browser-specific memory limits. AI (including CTC AI), live device collection, TSF and desktop update checks are unavailable. To use CTC AI, download the Windows desktop app or run Local Mode Web.bat, connect to CTC LAN/VPN and import your approved provider JSON in Ask AI. Check the sidebar build identifier against the latest successful Pages deployment; a failed build leaves the previous version online. See the [browser runtime guide](browser-runtime/README.md) for supported workflows and limitations.

### Windows Desktop

Download and run the latest Windows installer from [GitHub Releases](https://github.com/chaziyu/firewall-migration-tool/releases/latest). No separate Python or Node.js installation is required. Configuration processing runs locally and the application supports update checks.

### Local Web from Source

Clone the repository and run [Local Mode Web.bat](Local%20Mode%20Web.bat) on Windows.

```powershell
git clone https://github.com/chaziyu/firewall-migration-tool.git
cd firewall-migration-tool
& '.\Local Mode Web.bat'
```

The launcher prepares the isolated Python environment, installs backend dependencies, builds the frontend only when missing or stale (use `--rebuild` to force it). Both web launchers accept `--fast` to reuse a prepared runtime and frontend without content fingerprint checks; use normal startup after source or dependency changes, and opens the local workspace at http://127.0.0.1:5000. See the [development guide](docs/development/README.md) for prerequisites and CLI/developer workflows.

### LAN Hosting

Double-click [LAN Hosting CTC Test.bat](LAN%20Hosting%20CTC%20Test.bat) for isolated synthetic lab testing with temporary CTC AI enabled automatically. It binds a private IPv4 address on an OS-assigned port without authentication or transport encryption. Do not use it for real customer configurations, production or internet exposure. See the [deployment guide](docs/deployment/README.md).

## Supported Vendors

| Vendor | Configuration input | Live collection (local / desktop) |
| --- | --- | --- |
| Fortinet FortiGate | .conf, .cfg | — |
| Palo Alto PAN-OS | .xml | — |
| Cisco ASA | .cfg, .txt, .conf | SSH |
| Cisco FTD | .cfg, .txt, .conf, .json | FMC / FDM HTTPS API |
| Juniper SRX | .set, .txt, .conf | SSH |
| Check Point R81 | .json, .txt, .cfg | Management API |

PAN-OS TSF Explorer accepts .tgz and .zip archives. Experimental local/desktop archive readers also support FMC .tar backups and Check Point native .tgz/.tar.gz backups. Archive coverage is partial and format-dependent; do not treat a backup report as verified live configuration.

## Supported Migration Pairs

| Source | Supported targets and output formats |
| --- | --- |
| FortiGate | Palo Alto PAN-OS (.set), Cisco ASA (.cfg), Juniper SRX (.set), Check Point R81 (.json / .sh / .clish) |
| Palo Alto PAN-OS | FortiGate (.conf), Juniper SRX (.set), Cisco ASA (.cfg), Check Point R81 (.json / .sh / .clish), Cisco FTD (.json / .sh / .txt) |
| Cisco ASA | FortiGate (.conf), Palo Alto PAN-OS (.set), Cisco FTD (.json / .sh / .txt) |
| Check Point R81 | Palo Alto PAN-OS (.set), FortiGate (.conf) |

All 14 directional migration pairs produce reviewed offline exports only in the shared application; this is not a claim that every pair has been validated in the experimental browser runtime. Supported versions, coverage and manual activation requirements vary by pair. See [migration documentation](docs/architecture/migration.md) and the [conversion guide](src/fwmigrate/conversion/README.md).

## Security & Limitations

- Public web and LAN modes do not permit live device collection.
- Prefer local or desktop processing for sensitive configurations. Use sanitized inputs when sharing data.
- AI assistant requests may send supplied context to the external API provider; review its data-handling requirements before submitting sensitive information.
- The unauthenticated LAN lab launcher is for synthetic data only. Anyone who can reach the listener can use it. Do not expose it to the internet or use it for production.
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

Run `Run Local CI.bat` before pushing changes. Choose quick, full regression or an individual scope; use `--scope full` for noninteractive execution. Reports (`Local CI Results - *.txt`) contain command output and failure summaries. Desktop, Docker and performance scopes are optional; `all` includes them. See the [development guide](docs/development/README.md).
