# Unified & Simplified Migration Workflow

## Aim & Design Goal

The goal of this workflow is to provide a **linear, readable, low-friction conversion workflow** across **all 9 supported directional migration pairs** without legacy multi-panel review clutter:

1. **Extract once:** Upload or collect the source firewall configuration and inspect it in the normal report view.
2. **Minimize user matching:** Hide `AUTO` and backend-proposed mappings; surface **only** unresolved fields that need attention.
3. **Always-visible Convert action:** Place the target platform selector, readiness badge, and primary **Convert** button together in the top bar so auto-filled conversions can run in one click without scrolling.
4. **Pre-convert Conversion Scope Preview:** Above the mapping sections, a compact **Conversion Scope Preview** card shows `Ready`, `Needs mapping`, and `Manual / Unsupported` counts with category chips and an expandable per-category breakdown table before conversion runs.
5. **Structured 2-part matching workspace:**
   - **1. Target Environment:** Compact grid for global settings (`virtual_router`, `vsys`, `vdom`, `target_context`, `policy_package`, etc.).
   - **2. Interface & Zone Mappings:** One row per source interface (`Source | Scope | Target columns… | Status`) inside a scrollable table with a sticky header, search filter, `All / Missing / Edited` pills, and **Reset defaults**.
6. **Auto-fill with vendor conventions:** Pre-fill unresolved interfaces, zones, and required target fields using each target vendor's normal naming (preserving source port numbers, sanitizing zone names separately from interface names, and deduplicating interface assignments), while keeping every field editable.
7. **3-Tab Result Viewer & Standalone HTML Comparison Report:** After conversion (`prepare → approve → build`), present KPI metrics, native config/bundle downloads, a **Download HTML report (`.html`)** button (self-contained searchable Source → Target report), and a 3-tab viewer (**Converted Items**, **Manual / Excluded**, **Generated Config**).

---

## Navigation & Placement

- After uploading a **FortiGate** or **Palo Alto PAN-OS** configuration, **Convert / Migrate** appears in the left sidebar under the **`MIGRATION`** group **below `Diagnostics & Coverage`**.
- Clicking **Convert / Migrate** opens `UnifiedMigrationWorkflow` with a target-platform selector for all pairs supported by the uploaded source vendor.

---

## Supported Pairs (All 9 Directional Pairs)

| Source Vendor | Target Platform | Output Format |
| :--- | :--- | :--- |
| **FortiGate** | Palo Alto PAN-OS (`fortigate_to_palo_alto`) | `.set` + `.zip` bundle |
| **FortiGate** | Cisco ASA (`fortigate_to_cisco_asa`) | `.cfg` + `.zip` bundle |
| **FortiGate** | Juniper SRX (`fortigate_to_juniper_srx`) | `.set` + `.zip` bundle |
| **FortiGate** | Check Point R81 (`fortigate_to_checkpoint`) | `.clish` / `.sh` / `.zip` bundle |
| **Palo Alto PAN-OS** | FortiGate FortiOS (`palo_alto_to_fortigate`) | `.conf` + `.zip` bundle |
| **Palo Alto PAN-OS** | Juniper SRX (`palo_alto_to_juniper_srx`) | `.set` + `.zip` bundle |
| **Palo Alto PAN-OS** | Cisco ASA (`palo_alto_to_cisco_asa`) | `.cfg` + `.zip` bundle |
| **Palo Alto PAN-OS** | Check Point R81 (`palo_alto_to_checkpoint`) | `.json` / `.clish` / `.zip` bundle |
| **Palo Alto PAN-OS** | Cisco FTD / FMC (`palo_alto_to_cisco_ftd`) | `.json` / `.sh` / `.zip` bundle |

---

## Vendor-Conventional Auto-Fill Rules

For unresolved fields returned by `/design/prepare` or `/requirements`, `unifiedMigrationAdapter.ts` classifies each field's role (`unit`, `security_level`, `nameif`, `target_zone`, `target_interface`, or `value`) and pre-fills editable defaults while preserving source port numbers and avoiding duplicate interface assignments:

- **Palo Alto PAN-OS:** `ethernet1/<N>` (e.g., `port2` → `ethernet1/2`), `virtual_router` → `default`, `vsys` → `vsys1`
- **FortiGate:** `port<N>` (e.g., `ethernet1/1` → `port1`), `vdom` → `root`
- **Juniper SRX:** `ge-0/0/<N-1>`, `unit: 0`, `routing_table` → `inet.0`
- **Cisco ASA:** `GigabitEthernet0/<N-1>`, `nameif` derived from the source interface name, and `security_level` (`0` for WAN/outside/untrust/ext, `100` for LAN/inside/trust/internal, `50` otherwise)
- **Zones / Choices:** Zones are detected before interface patterns and sanitized from the source name (e.g., `ssl.root` → `ssl_root`), never assigned `ethernet1/N`. Choices default to the first valid option.

Users can filter/search/edit any pre-filled field before clicking **Convert**, reset edited rows back to defaults, or click **Edit mappings** after conversion to adjust and re-run.

---

## Summary of Code Changes

### Frontend Features & Layout
- `src/frontend/src/features/migration/unifiedMigrationAdapter.ts`
  - Normalizes `prepare` and `approve → build → download` across all 9 migration pairs (`UNIFIED_PAIR_CATALOG`, `prepareUnifiedMigration`, `executeUnifiedConversion`).
  - Adds `groupUnifiedFields` (`globalFields`, `mappingColumns`, `mappingRows`) to collapse per-interface fields into 1 table row across all 9 pairs.
  - Fixes role detection so `target_zone` / `nameif` / `security_level` / `unit` are checked before `target_interface`.
- `src/frontend/src/features/migration/UnifiedMigrationWorkflow.tsx`
  - Implements the linear top-bar + Target Environment + grouped Interface & Zone Mappings table + Conversion Result KPI/download/excluded-table/preview workflow across all 9 pairs.
  - Removes the legacy `Advanced review` toggle and multi-panel review components.
- `src/frontend/src/features/migration/UnifiedMigrationWorkflow.module.css`
  - Feature-scoped styles using design tokens from `tokens.css`.
- `src/frontend/src/features/migration/types.ts`
  - Hosts shared `DestinationEvidence` and `MigrationCoverageReport` types used by pair API/type modules.

### Tests
- `src/frontend/tests/unifiedMigrationWorkflow.test.mjs`
  - Verifies all 9 pairs in `UNIFIED_PAIR_CATALOG`, `fortigate_to_palo_alto` auto-convert & sanitized zone auto-fill + row grouping, `fortigate_to_cisco_asa` and `fortigate_to_juniper_srx` multi-column row grouping, `palo_alto_to_fortigate` interface mapping + override conversion, and removal of legacy `Advanced review` references.

---

## Verification

Verified in `src/frontend`:
- `npm test`
- `npm run lint`
- `npm run build` (`tsc -b && vite build`)
