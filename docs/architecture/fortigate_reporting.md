# FortiGate Reporting Layer Architecture

## Entry Gate & Baseline

- Branch: `refactor/fortigate-reporting`
- Base revision: `a9c64be91e22fa8fc7f046a376c95d5527f75fe4` (`refactor(fortigate): complete validation V6-V9`)
- Platform acceptance: EXE and Static Web/WASM acceptance are user-owned and outside this source-level refactoring plan.

## Architecture Overview

```text
FortiGateSourceResult (extracted + derived + validation)
             |
             v
Analysis-owned ReportContext (lazy, bounded where required)
             |
             v
Shared domain projections / source evidence / summaries
             |
      +------+-------+
      |              |
      v              v
Web JSON adapter     Excel adapter
summary + detail     Fast / Full workbook
```

### Target Module Ownership

All paths below are relative to `src/fwmigrate/vendors/fortigate/`.

| Module | Ownership |
|---|---|
| `source_report.py` | Public `FortiGateSourceReporter` / `FortiGateSourceResult` entry point |
| `reporting/context.py` | Analysis-owned lazy `ReportContext` (validation index, typed source inventory, source evidence, path/identity indexes, NAT joins) |
| `reporting/evidence.py` | Neutral source evidence classification, extraction coverage, diagnostic inventory rows |
| `reporting/source_details.py` | Neutral safe model/raw detail projection and secret redaction |
| `reporting/validation.py` | Neutral validation finding projection and severity totals |
| `reporting/objects.py` | Address values and canonical address report records |
| `reporting/firewall.py` | Policy sequence positions and policy decision evidence |
| `reporting/nat.py` | Policy NAT grouping and review helpers |
| `reporting/network.py` | SD-WAN rule, member, and health-check report values |
| `reporting/topology.py` | Shared SD-WAN topology row projection |
| `reporting/vpn.py` | Credential presence metadata helper |
| `reporting/system.py` | FortiClient EMS state/counts, email alert records, replacement messages |
| `web_report/` | Thin Web JSON adapter (summary + deferred/detail dispatch) |
| `export/` | Thin Excel Fast/Full workbook adapter |

## Moved Symbol Ownership (Legacy -> Canonical)

| Legacy location | Symbol | Canonical owner |
|---|---|---|
| `report_values.py` | `address_value`, `address_report_records` | `reporting/objects.py` |
| `report_values.py` | `policy_positions`, `policy_decision` | `reporting/firewall.py` |
| `report_values.py` | `policy_nat_entries`, `policy_nat_review` | `reporting/nat.py` |
| `report_values.py` | `sdwan_rule_values`, `sdwan_member_labels`, `sdwan_health_values`, `sdwan_member_values` | `reporting/network.py` |
| `report_values.py` | `sdwan_topology_rows` | `reporting/topology.py` |
| `report_values.py` | `credential_presence` | `reporting/vpn.py` |
| `report_values.py` | `fctems_configuration_state`, `fctems_inventory_counts`, `email_alert_records`, `replacement_message_rows` | `reporting/system.py` |
| `web_report/shared.py` | `classify_source_evidence`, `diagnostic_inventory_rows`, `_source_evidence` | `reporting/evidence.py` |
| `web_report/shared.py` | `_source_details`, `_source_rows`, `_sanitize_pre_sanitized_field` | `reporting/source_details.py` |

## Phase Ledger

| Phase | Focus | Status | Notes |
|---|---|---|---|
| P1 | Inventory and performance baseline | Done | Baseline snapshot & metrics captured at `fortigate_reporting_p1_{snapshot,metrics}.json` |
| P2 | Domain module organisation and naming | Done | Neutral `reporting/` package created; `report_values.py` and `web_report/shared.py` delegate with zero parallel logic |
| P3 | Shared report context and projection contracts | Done | Lazy `ReportContext` on `FortiGateSourceResult`, reused by Web and Excel |
| P4 | Source evidence, inventory and validation projection | Done | Neutral `evidence.py`/`validation.py`; Excel no longer imports `web_report.shared` |
| P5 | Object, policy, NAT and security consolidation | Done | All object/policy/NAT callers migrated to `reporting.*`; `policy_nat_index` reused via `ReportContext` |
| P6 | Network, topology, routing, VPN and system consolidation | Done | All network/topology/VPN/system callers migrated to `reporting.*` |
| P7 | Thin Web adapter and deferred dispatch | Done | Explicit `_DETAIL_SECTION_HANDLERS` dispatch via `ReportContext` |
| P8 | Excel adapter and sheet registry simplification | Done | Hoisted module-level `_SHEET_BUILDERS`; removed per-sheet dict reconstruction |
| P9 | Algorithmic and memory optimisation | Done | Benchmark metrics captured and compared against P1 |
| P10 | Consumer migration, legacy retirement and source acceptance | Done | Retired `report_values.py`; migrated address-semantics checks (now in `tests/analysis/test_safety.py`); final snapshot & verification recorded |

## Intentional Surface Differences

- Excel Fast omits `Source Inventory` and `Extraction Coverage` command-level sheets; Excel Full includes them.
- Web deferred mode omits large detail collections and `source_inventory` rows, serving them via `detail_section`.
- Excel workbook-specific message deduplication (`_ExcelContext.issues_for`) and spreadsheet formula protection remain in the Excel adapter.
- Source reporter remains independent of target conversion.
