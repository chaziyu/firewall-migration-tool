# Documentation

## Current documentation

- Architecture: [backend](architecture/backend.md), [frontend](architecture/frontend.md), [desktop](architecture/desktop.md), [migration](architecture/migration.md), [session and cache](architecture/session_cache.md).
- FortiGate: [source model domains](architecture/fortigate_model_domains.md), [model architecture](architecture/fortigate_model_architecture.md).
- [FortiGate extraction architecture](architecture/fortigate_extraction.md).
- Development: [setup and scripts](development/README.md), [testing and CI](development/testing.md).
- FortiGate SSL VPN: [reporting and configuration observations](development/ssl_vpn_reporting.md).
- Check Point: [backup extraction coverage and limits](references/vendor/checkpoint.md#backup-extraction-coverage).
- Experimental FMC backup: [local archive diagnostics](development/fmc_backup_reader.md), [deep extraction and measured comparison](development/fmc_backup_deep_extraction.md).
- Reporting: [engineer Excel workbooks](development/engineer_excel.md).
- Diagnostics: [unified extraction reporting](development/unified_diagnostics.md).
- Deployment: [server web, browser-local, LAN and desktop](deployment/README.md), [experimental browser runtime](../browser-runtime/README.md), [desktop release](deployment/desktop_release.md).
- Technical references: [vendor and semantic evidence](references/README.md).
- Code-local guides: [frontend styling](../src/frontend/STYLE_GUIDE.md), [conversion package](../src/fwmigrate/conversion/README.md).
- [Active baselines](baselines/README.md) and [historical records](archive/README.md).

## Documentation conventions

Use English, lowercase snake_case filenames (README.md and established agent/style guides are exceptions), one H1 for authored guides, descriptive headings and relative repository links. Keep vendor evidence intact, including original source hierarchy where needed. Cite official versions and scope. Separate active rules from historical measurements; do not duplicate a source of truth.

| Topic | Authority |
| --- | --- |
| Runtime versions and dependencies | .python-version, .node-version, pyproject.toml, frontend package.json |
| Environment and defaults | .env.example and runtime settings |
| CI behavior | .github/workflows/ |
| Architecture | architecture/ |
| UI styling | src/frontend/STYLE_GUIDE.md |
| Vendor semantics | references/ |
| Agent rules | AGENTS.md |
| Measurements | baselines/ and archive/ |

Run `python -m scripts.audits.audit_documentation` before committing documentation changes. External URLs and heading anchors require manual review; the lightweight check validates local file paths and names.
