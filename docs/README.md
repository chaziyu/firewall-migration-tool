# Documentation

Docs describe the current system state (Single Source of Truth). Historical changes, refactor plans, and phase records live in Git history, PRs, and CI artifacts — not in `docs/`.

## Structure

- **Architecture (`architecture/`)**: [backend](architecture/backend.md), [frontend](architecture/frontend.md), [desktop](architecture/desktop.md), [migration](architecture/migration.md), [session and cache](architecture/session_cache.md), and vendor architecture: [FortiGate](architecture/vendors/fortigate.md).
- **Development (`development/`)**: [setup and scripts](development/README.md), [testing and CI](development/testing.md), [engineer Excel workbooks](development/engineer_excel.md), [FortiGate SSL VPN reporting](development/ssl_vpn_reporting.md), [TSF investigation](development/tsf_investigation.md), [unified diagnostics](development/unified_diagnostics.md), [FMC backup reader](development/fmc_backup_reader.md), [FMC backup deep extraction](development/fmc_backup_deep_extraction.md), [FMC quick search](development/fmc_quick_search.md).
- **Deployment (`deployment/`)**: [static web, local dev, desktop, and AI chat](deployment/README.md), [Windows Server IIS](deployment/windows_server.md), [desktop release procedure](deployment/desktop_release.md).
- **References (`references/`)**: [vendor and semantic evidence](references/README.md).
- **Limitations**: [current limitations and open acceptance items](limitations.md).
- **Code-local guides**: [frontend styling](../src/frontend/STYLE_GUIDE.md), [conversion package](../src/fwmigrate/conversion/README.md), [experimental browser runtime](../browser-runtime/README.md).

## Documentation conventions and lifecycle

Use English, lowercase `snake_case` filenames (`README.md` and established agent/style guides are exceptions), one H1 for authored guides, descriptive headings, and relative repository links. Update docs using **Replace, not Append** — replace outdated architecture descriptions instead of adding phase logs or historical snapshots.

| Scenario | Action |
| --- | --- |
| New feature | Update the owning current-state doc |
| Architecture refactor | Replace old architecture text |
| Module retirement | Remove its doc section in the same change |
| Temporary implementation plan | Keep outside permanent `docs/` |
| Regression / benchmark baselines | Store under `scripts/benchmarks/baselines/` or `tests/` |
| Versions, dependencies, defaults | Defer to config files — do not duplicate |
| History and acceptance logs | Rely on Git history, PRs, and CI artifacts |

| Topic | Authority |
| --- | --- |
| Runtime versions and dependencies | `.python-version`, `.node-version`, `pyproject.toml`, `src/frontend/package.json` |
| Environment and defaults | `.env.example` and runtime settings |
| CI behavior | `.github/workflows/` |
| Architecture | `docs/architecture/` |
| UI styling | `src/frontend/STYLE_GUIDE.md` |
| Vendor semantics | `docs/references/` |
| Open limitations | `docs/limitations.md` |
| Baselines and benchmarks | `scripts/benchmarks/` |
| Agent rules | `AGENTS.md` |

Run `python -m scripts.audits.audit_documentation` before committing documentation changes. External URLs and heading anchors require manual review; the check validates local file paths and names.
