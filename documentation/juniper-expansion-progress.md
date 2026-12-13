# Juniper SRX Phases 1–9 Progress

This file tracks execution of `Juniper_SRX_Phases_1-9_Execution_Plan.md` against the repository at the start of this run.

The coverage and validation figures below are the original Phases 1–9 snapshot. The current expanded 18-command fixture and final A–L validation are tracked in [remaining-gaps progress](juniper-remaining-gaps-progress.md).

## Baseline

- Checkout: `codex/juniper-srx-phases-1-9`, based on local `32c056f7b4a8f476fcdd1707f6a9e6589e51b3e4`.
- Initial worktree was clean. The plan's cited `main` revision (`f1f3d381...`) is not this checkout's HEAD; no fetch or remote branch mutation was performed.
- RTK is not installed in this environment. Commands use the repository's `.venv` or native PowerShell/Git directly.
- The referenced unresolved-reference CSV and a representative source configuration were not present in the workspace. Customer-specific baseline deltas and live platform validation are therefore unavailable.
- Existing Juniper implementation already includes typed source models/handlers for addresses, applications, policies, NAT, interfaces, routing, VPN, security, administration and DHCP, plus shared accounting, relationships, deferred Web reporting, Fast/Full Excel, and a synthetic benchmark. Existing behavior must be audited before extension.
- Initial focused baseline: Juniper and Excel pipeline tests: 44 passed.

## Phase status

| Phase | Status | Work and evidence | Remaining gate |
|---|---|---|---|
| 1. Address books and references | PARTIAL | Added missing address-set member dependencies, scoped lookup and NAT/global resolution tests, and validation for member gaps, cycles, reserved names, and address/address-set collisions. Historical zone-local addresses/sets are now typed under stable `zone-local:<zone>` identities. | No customer baseline config/CSV; legacy zone-local records remain `SOURCE_ONLY` and excluded from resolution until the source release is verified. |
| 2. Application catalog | PARTIAL | Added catalog provenance/version-scope/completeness metadata. Unknown `junos-*` and dynamic `junos:*` references remain explicitly unverified. | Full version/platform catalog and device-provided defaults are unavailable; no application names or port/ALG data were inferred. |
| 3. Implicit objects and validation | PARTIAL | Existing context-aware resolution, inheritance, activation tracking, and provenance retained. | Full implicit-table/routing-instance context matrix and resolution outcome taxonomy are not completed. |
| 4. Extraction coverage audit | PASS (synthetic scope) | Added deterministic, value-free command CSV and summary JSON; the 13-command fixture accounts for every original command and one inherited effective statement. | Customer config, device version, platform, and collection completeness are not available; only fixture statistics are generated. |
| 5. Policy, NAT, interfaces and routing | PARTIAL | Existing typed handlers/reporting audited. Added Web/deferred detail and Fast/Full Excel parity checks for address, application, policy, and coverage rows. | Not every listed hierarchy has release-matched syntax/field fixtures or runtime comparison. |
| 6. Where Used | PARTIAL | Added cached-analysis API support for Juniper, scoped address/application set expansion, dependency sites, IPv4 ranges, IPv6 prefixes, and cycle-safe upward membership. | Does not yet expose the complete transitive graph for all VPN, DHCP, route, profile, policy, and interface object classes. |
| 7. VPN and advanced security | PARTIAL | Existing handlers retained. Added Web/Full Excel regression proving IKE PSK, login password, and RADIUS secret values do not leak. | No catalog/license/certificate/device evidence; release/platform feature coverage remains incomplete. |
| 8. Security audit and troubleshooting parity | BLOCKED | Juniper remains excluded from simulator/security-audit UI gates, preventing unsupported runtime conclusions. | Junos-native policy/route/packet evaluators and an evidence corpus are still required before enabling capabilities. |
| 9. Administration, HA and monitoring | PARTIAL | Existing administration/HA/DHCP/monitoring handlers retained; secret redaction is covered across preview and Full Excel. | HA state, service health, leases, and operational monitoring remain unverified without collected runtime evidence. |

## Validation and benchmarks

| Check | Result |
|---|---|
| Baseline Juniper/report tests | 44 passed |
| Added focused Juniper tests | 20 passed |
| Juniper-only Ruff | Passed |
| Full Python regression | 1,650 passed, 1 skipped, 21 subtests passed |
| Python compileall | Passed |
| Full repository Ruff | Passed |
| Frontend tests | 171 passed; test output included a non-failing WebSocket port-in-use warning |
| Frontend lint | Passed |
| Frontend production build | Passed |
| Coverage fixture | 13 original commands: 12 `TYPED`, 1 `SOURCE_ONLY`, 1 inherited effective statement, 0 unresolved references |
| Official-reference review | Relevant Juniper CLI/security references were checked and linked per hierarchy; release/platform behavior that requires a device or VM remains unverified. |
| Live collection/device behavior | Not run; no appliance authorization or source evidence supplied. |
| Native parity/build | No native code changed. Shared IP matching retains the existing native/Python implementation; a Juniper-specific parity matrix was not run. |

### Synthetic benchmark comparison

Identical source sizes and three iterations were used before and after the scoped code changes. Times are medians. Memory is `tracemalloc` peak. The payload stayed byte-identical for each input.

| Workload | Before optimized: analysis / eval / preview ms | After optimized: analysis / eval / preview ms | Payload bytes | Peak memory before -> after |
|---|---:|---:|---:|---:|
| 1k realistic | 577.83 / 117.30 / 159.46 | 562.52 / 109.66 / 141.89 | 788,739 | 18.94 -> 19.05 MB |
| 5k realistic | 3,494.37 / 905.91 / 660.77 | 3,238.37 / 787.08 / 697.68 | 3,671,733 | 98.84 -> 101.35 MB |
| 1k repeated hostname | 303.50 / 94.16 / 73.17 | 202.75 / 61.72 / 55.41 | 64,957 | 9.27 -> 9.18 MB |
| 727 KiB hostname stress | 2,092.64 / 643.01 / 518.31 | 2,968.09 / 934.81 / 662.17 | 624,383 | 88.86 -> 88.86 MB |

The 727 KiB case was repeated in isolation: optimized analysis was 3,588.12 ms, evaluation 897.02 ms, preview 836.63 ms, and payload 624,383 bytes. That workload is materially slower than its pre-change median; the cause is unresolved and no performance improvement is claimed for it. The unchanged 1k/5k payload sizes and stable memory do not remove this risk.

## Change log

- 2026-12-13: Created the dedicated local feature branch and recorded initial repository state. No device access, publishing, merge, or push performed.
- 2026-12-13: Added address-book dependency/validation coverage, a partial application-catalog evidence contract, the Juniper coverage auditor and synthetic output, Juniper Where Used API support, and Web/Fast/Full Excel and secret-redaction tests.
- 2026-12-13: Full Python, frontend, compile and lint/build validations passed. Synthetic benchmark comparison recorded, including an unresolved slowdown on the 727 KiB hostname stress workload.
