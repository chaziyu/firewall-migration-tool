# Migration Support Matrix

Authoritative capability, scope, destination-comparison, and execution reference for all nine directional migration pairs.

> **Important**: All workflows produce **partial, offline exports** (`deployment_available=False`, `export_is_complete_migration=false`). No pair performs live device push, commit, publish, or policy installation.

---

## Supported Migration Pairs

All pairs emit `migration_report.json` alongside their target artifacts.

| Source | Target | Pair ID | Target Baseline | Format | Primary Artifacts | Destination Comparison |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **FortiGate** | **Palo Alto PAN-OS** | `fortigate_to_palo_alto` | PAN-OS 11.1 | `.set` | `palo_alto_config.set` | Optional PAN-OS XML (`REUSE`, `CONFIGURE`, `CREATE`, `BLOCK`) |
| **PAN-OS** | **FortiGate** | `palo_alto_to_fortigate` | FortiOS 7.4.6 (NAT / profile-based) | `.conf` (`cli`) | `fortigate_config.conf` | Optional FortiGate config (`REUSE`, `CREATE`, unreferenced-port `CONFIGURE`) |
| **PAN-OS** | **Juniper SRX** | `palo_alto_to_juniper_srx` | Junos 25.2R1 standalone (root) | `.set` | `juniper_config.set` | Optional family-complete Junos snapshot for exact reuse |
| **PAN-OS** | **Cisco ASA** | `palo_alto_to_cisco_asa` | ASA 9.20 routed single-context | `.cfg` | `asa_config.cfg` | Optional ASA snapshot for exact reuse; existing traffic blocked |
| **PAN-OS** | **Check Point** | `palo_alto_to_checkpoint` | R81 Management API 1.8.1 + Gaia | `.json` + `.sh` + `.clish` | `checkpoint_management_operations.json`, `checkpoint_management.sh`, `gaia_config.clish` | Optional Management JSON for UID reuse; existing policy & Gaia blocked |
| **PAN-OS** | **Cisco FTD** | `palo_alto_to_cisco_ftd` | FMC REST API 7.7.0 (FMC-managed) | `.json` + `.sh` + `.txt` | `cisco_fmc_operations.json`, `cisco_fmc_curl.sh`, `ftd_application_instructions.txt` | Optional FMC REST bundle (`domain_id` match) for reuse; existing policy blocked |
| **FortiGate** | **Cisco ASA** | `fortigate_to_cisco_asa` | ASA 9.20 routed single-context | `.cfg` | `asa_config.cfg`, `target_mapping.yaml`, `source_inventory.xlsx` | Optional ASA snapshot for reuse; existing NAT blocks traffic |
| **FortiGate** | **Juniper SRX** | `fortigate_to_juniper_srx` | Junos 25.2R1 standalone | `.set` | `juniper_config.set`, `target_mapping.yaml` | Optional Junos snapshot for exact reuse & empty-policy check |
| **FortiGate** | **Check Point** | `fortigate_to_checkpoint` | R81 Management API 1.8.1 + Gaia | `.json` + `.sh` + `.clish` | `checkpoint_management_operations.json`, `checkpoint_management.sh`, `gaia_config.clish` | Optional Management JSON for UID reuse & cleanup-only Drop insertion |

---

## Workflow & Security Contract

### Web Workflow (Primary)
All pairs follow **Source → Target setup → Review conversion → Download**:
1. **Source**: Upload a vendor-native config or sanitized snapshot.
2. **Target setup**: Choose source scope (`VDOM` / `VSYS`), target options, interface/zone/router mappings, and optional destination snapshot. Draft edits do not grant approval.
3. **Review conversion**: Inspect coverage, dependency chains, conflicts, and candidate commands, then click **Approve**.
4. **Download**: Export deterministic commands/specs, `migration_report.json`, and the ZIP bundle.

Workspace state is memory-only for the active session; changing source, scope, options, destination evidence, or selections immediately revokes prior approvals and artifacts.

### Dispositions & Coverage States
- **Render dispositions**: `CREATE` (emit missing resource), `CONFIGURE` (approved additive change on compatible resource), `REUSE` (matched existing target), `BLOCK` (emit nothing; blockers propagate).
- **Coverage states**: `RENDERED` (emitted), `REUSED` (matched target), `DEPENDENCY_BLOCKED` (blocked by prerequisite/group), `MANUAL` (unsupported or semantic blocker), `PENDING` / `NOT_APPROVED` (eligible, not selected).
- Coverage tracks source records, not traffic equivalence.

### Approval, Snapshots & Secrets
- **Signed approval**: Web exports require an HMAC-signed approval envelope (24h TTL) bound to source SHA-256, destination SHA-256, options/scope, selections, and dependency closure.
- **Single immutable artifact**: Preview, single-file download, and ZIP bundle use the exact same `RenderedMigration` (matching file list and SHA-256).
- **Destination snapshots**: Sanitized on upload and require explicit `target_evidence` metadata (`context`, `version`, `mode`, `complete_families`). Missing tables never prove absence, and comparison never proves hardware fit, capacity, licensing, or live acceptance.
- **Secret redaction**: Passwords, hashes, PSKs, private keys, API keys, tokens, shared secrets, and sensitive SNMP communities are redacted across all inputs, previews, Excel workbooks, reports, and exports.
- **CLI (optional / unapproved)**: `fwmigrate migrate --source-vendor <src> --target-vendor <dst> --input <file> --output <dir> --format <fmt> [--zone-map map.yaml] [--target-config dst]` produces unapproved review material without web signing.

---

## Pair Coverage

### FortiGate → Palo Alto PAN-OS (`fortigate_to_palo_alto`)
- **Baseline & Output**: PAN-OS 11.1 (`.set`) — `palo_alto_config.set`, `migration_report.json`.
- **Supported**:
  - Explicit VDOM → VSYS, virtual routers, interfaces, zones, and device-scoped management profiles (with permitted CIDRs).
  - FortiOS 7.2.13 documented defaults (`deny` policy action, `static-nat` VIP, Phase 2 PFS `enable`, lifetime `43200s`) separated from explicit state with provenance.
  - Bounded object naming, `ssl-ssh-profile` `no-inspection`, `tunnel.N` site-to-site proposals, unnumbered tunnel static routes, scoped user/group mappings, and non-secret IPsec crypto profiles (`AES-128/256-CBC` + `SHA-256/384/512`).
  - Bounded SNAT/VIP service-union expansion, isolated combined overload-pool SNAT + static VIP, single TCP/UDP VIP port translation, and flat disjoint VIP groups.
- **Manual / Blocked**: Gateway auth, peer identity, Phase 2 selectors, secrets, custom all-protocol services, unverified port preservation, decryption profiles, DHCP/route-priority/VRF differences, IPv6/mixed-family policies, and Central-SNAT / NGFW-mode VDOMs.
- **Destination Comparison & Apply**: Offline mode proposes `ethernet1/N`. With PAN-OS XML, validates `REUSE` / `CONFIGURE` / `CREATE` / `BLOCK` and optionally scopes ports to PA-820 (`ethernet1/1`–`ethernet1/12`). Load and commit `.set` manually in PAN-OS.

### Palo Alto PAN-OS → FortiGate (`palo_alto_to_fortigate`)
- **Baseline & Output**: FortiOS 7.4.6 NAT / profile-based NGFW (`.conf`) — `fortigate_config.conf`, `migration_report.json`.
- **Supported**:
  - One standalone VSYS; preserves shared object identity. Derives PAN-OS 11.1 rule defaults and predefined HTTP (`TCP 80/8080`) / HTTPS (`TCP 443`) services with provenance.
  - IPv4 subnet/range/FQDN objects, static address/service groups, TCP/UDP port intervals, inactive `<override><no/></override>` service timeouts, one-time & uniform recurring schedules (confirmed timezone), primary IPv4 L3 ethernet/VLAN interfaces, L3 zones (intrazone deny), and ordered L3/L4 `application any` rules (with predecessor chains).
  - Central-NAT SNAT (sole interface IP or literal pool when disjoint; disabled rules kept as `inactive_nat` evidence), isolated static address-only DNAT (`/32` VIP + `match-vip-only enable`), and VRF 0 static routes.
- **Manual / Blocked**: Target must use Central NAT mode (generated CLI does not change device mode). Panorama/template inheritance, App-ID, `application-default`, inspection profiles, port-translated/dynamic/bidirectional/combined NAT, non-disjoint NAT, and self-referential gateways remain manual.
- **Destination Comparison & Apply**: Native FortiGate config validates firmware/operating/NGFW/NAT/VDOM compatibility (`REUSE` exact match, `CREATE` empty table, `CONFIGURE` unreferenced `0.0.0.0 0.0.0.0` ports). Apply reviewed CLI manually.

### Palo Alto PAN-OS → Juniper SRX (`palo_alto_to_juniper_srx`)
- **Baseline & Output**: Junos 25.2R1 standalone, root context (`.set`) — `juniper_config.set`, `migration_report.json`.
- **Supported**: One standalone VSYS with physical ports, logical units, VLAN tags, security zones, ordered L3/L4 policies (with active-predecessor zone-pair chains), omitted-schedule PAN-OS 11.1 defaults, and static routes (preference, metric, next hop).
- **Manual / Blocked**: App-ID, all named schedules (including `always`), inspection profiles, NAT, routing/policy ambiguity, and self-referential gateways.
- **Destination Comparison & Apply**: Family-complete Junos 25.2R1 snapshot enables exact `REUSE` (including static-route preference); populated/ambiguous policy placement stays blocked. Load `.set`, run `commit check`, and commit explicitly.

### Palo Alto PAN-OS → Cisco ASA (`palo_alto_to_cisco_asa`)
- **Baseline & Output**: ASA 9.20 routed single-context (`.cfg`) — `asa_config.cfg`, `migration_report.json`.
- **Supported**: One standalone VSYS with target ports, `nameif`, security levels (`0–100`), connected/static routes, explicit TCP/UDP rules (no inspection/logging), bounded ACE expansion, explicit unlogged default Drops, and whole-destination egress proof (single atomic approval unit).
- **Manual / Blocked**: Requires explicit empty-target, routing-completeness, capacity, and return-routing attestations. Active/unknown NAT, named schedules, App-ID, FQDN/IPv6, and topology ambiguity stay blocked.
- **Destination Comparison & Apply**: Native ASA snapshot supports exact address/port object reuse; existing target traffic placement stays blocked. Apply, validate, and save manually on ASA.

### Palo Alto PAN-OS → Check Point (`palo_alto_to_checkpoint`)
- **Baseline & Output**: R81 Management API 1.8.1 + Gaia (`.json`, `.sh`, `.clish`) — `checkpoint_management_operations.json`, `checkpoint_bindings.json`, `checkpoint_management.sh`, `gaia_config.clish`, `migration_decisions.json`, `migration_report.json`.
- **Supported**: One standalone VSYS → fresh policy package, access layer, Drop cleanup anchor (`install-on` + domain reviewed), IPv4 hosts/subnets/ranges, static address groups, atomic TCP/UDP services/groups, and unrestricted-zone (`from any`, `to any`, `application any`) L3/L4 rules bound via `{$response_binding:...}`.
- **Manual / Blocked**: Zone-constrained policies, active/unknown NAT, App-ID, named schedules, inspection/logging profiles, and Gaia interface/static-route commands.
- **Destination Comparison & Apply**: Management JSON export supports address/group UID reuse (auto-NAT disabled); existing policy & Gaia stay blocked. Log in separately, run `bash checkpoint_management.sh /path/to/existing-session.json` (`mgmt_cli` + `jq`), then publish and install policy manually.

### Palo Alto PAN-OS → Cisco FTD (`palo_alto_to_cisco_ftd`)
- **Baseline & Output**: Cisco FMC REST API 7.7.0, FMC-managed FTD (`.json`, `.sh`, `.txt`) — `cisco_fmc_operations.json`, `cisco_fmc_bindings.json`, `cisco_fmc_curl.sh`, `ftd_application_instructions.txt`, `migration_decisions.json`, `migration_report.json`.
- **Supported**: One standalone VSYS with explicit FMC host/IP and `domain_id` UUID; fresh Access Control Policy + default rule; IPv4 hosts/subnets/ranges, static network groups, atomic TCP/UDP port objects/groups, security zones, and ordered L3/L4 universal rules (unlogged Drop defaults).
- **Manual / Blocked**: FDM / FTD device CLI modes fail closed. `application-default`, App-ID, active/unknown NAT, named schedules, logging/inspection profiles, device interface assignments, and static routes stay blocked.
- **Destination Comparison & Apply**: FMC REST bundle (`fmc-rest-bundle`, matching `domain_id`) enables network/port/zone ID reuse; existing policy insertion stays blocked. Run `bash cisco_fmc_curl.sh [TOKEN_FILE]` (requires Python 3.11+; prompts privately without `TOKEN_FILE`, stops on error without retry), reconcile any partial changes, then assign interfaces/policies and deploy in FMC manually.

### FortiGate → Cisco ASA (`fortigate_to_cisco_asa`)
- **Baseline & Output**: ASA 9.20 routed single-context, one VDOM (`.cfg`) — `asa_config.cfg`, `migration_report.json`, `migration_decisions.json`, `target_mapping.yaml`, `source_inventory.xlsx`.
- **Supported**: IPv4 `ipmask`/`iprange`, static address/service groups, explicit TCP/UDP services, physical Ethernet interfaces (`nameif`, security level, IPv4, state), ASAv VLAN subinterfaces (with platform/capacity confirmation & mapped parent), IPv4 static routes, recurring weekly time ranges (timezone match), ordered ingress ACLs, per-interface default-deny, `access-group` bindings (when target bindings are confirmed empty), and one constrained static host SNAT case (`no-proxy-arp`, HTTPS, `destination any`, `fixedport`/`port-preserve`, confirmed return).
- **Manual / Blocked**: PAT, VIP/DNAT, non-`any` NAT destinations, central SNAT, inspection, and uncertain NAT ordering.
- **Destination Comparison & Apply**: Native ASA snapshot supports exact address and physical-interface reuse; existing NAT/bindings block traffic export until independence is proven. Review hardware fit, routing, ARP, and licensing, then apply and save manually.

### FortiGate → Juniper SRX (`fortigate_to_juniper_srx`)
- **Baseline & Output**: Junos 25.2R1 standalone (`.set`) — `juniper_config.set`, `migration_report.json`, `migration_decisions.json`, `target_mapping.yaml`.
- **Supported**: `ge-0/0/N` ports, tagged VLAN units (vSRX requires platform confirmation + tagged-only `0.0.0.0 0.0.0.0` parent), zones, IPv4 objects/groups (`FABRIC_DEVICE` manual), TCP/UDP, IP protocols `1–254`, ICMP type/code, `application any`, static routes (distance → preference), FortiOS 7.2.13 header defaults with provenance, and one constrained fixed-pool SNAT case (`port no-translation`).
- **Manual / Blocked**: Interface PAT, central SNAT, VIP/DNAT, FQDN runtime cache, host-inbound services, and UTM/identity.
- **Destination Comparison & Apply**: Junos snapshot enables exact reuse and absence checks; new policy output requires family-complete empty policy evidence (`deny-all` permitted) with no NAT/routing ambiguity. Load `.set`, run `commit check`, and commit explicitly.

### FortiGate → Check Point (`fortigate_to_checkpoint`)
- **Baseline & Output**: R81 Management API 1.8.1 + Gaia Clish (`.json`, `.sh`, `.clish`) — `checkpoint_management_operations.json`, `checkpoint_bindings.json`, `checkpoint_management.sh`, `gaia_config.clish`, `migration_decisions.json`, `migration_report.json`.
- **Supported**:
  - One VDOM. Management API: IPv4 hosts/networks/ranges, IPv6 `ipprefix` hosts/networks, explicit TCP/UDP services, leaf-expanded static groups, ordered IPv4 rules (`interfaces: any`, `schedule: always`, NAT/UTM disabled), fresh package or insertion above confirmed Drop cleanup.
  - Gaia Clish: Enabled IPv4/IPv6 static routes with same-family gateway (blackhole disabled, no device/VRF/distance/dynamic-gateway selector).
- **Manual / Blocked**: IPv6 policies/groups/NAT, interface-bound rules, non-`always` schedules, NAT, central SNAT, inline layers, and UTM/identity. Management and Gaia planes are independent.
- **Destination Comparison & Apply**: Management JSON supports object UID reuse (auto-NAT disabled) and Drop cleanup verification. Run `bash checkpoint_management.sh /path/to/existing-session.json` (`mgmt_cli` + `jq`), then publish, install policy, and save Gaia separately.

---

## Official Vendor References

Pinned selected references in this repository:
- [FortiGate Selected CLI References](official-cli-references-selected%20version/FortiGate%20Selected%20CLI%20References.md) (FortiOS 7.4.6)
- [Palo Alto Selected CLI References](official-cli-references-selected%20version/Palo_Alto_Selected_CLI_References.md) (PAN-OS 11.1)
- [Cisco ASA Selected Configuration References](official-cli-references-selected%20version/Cisco_ASA_Selected_Configuration_References.md) (ASA 9.20)
- [Cisco FTD Selected Configuration References](official-cli-references-selected%20version/Cisco_FTD_Selected_Configuration_References.md) (FMC REST API 7.7.0)
- [Juniper Selected CLI References](official-cli-references-selected%20version/Juniper_Selected_CLI_References.md) (Junos 25.2R1)
- [Check Point R81 Selected CLI and Management API References](official-cli-references-selected%20version/Check_Point_R81_Selected_CLI_and_Management_API_References.md) (R81 Management API 1.8.1)

External vendor baselines:
- [FortiOS 7.2.13 CLI Reference](https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/9b85aed5-fafc-11f0-8b43-d2943efe5b2f/FortiOS-7.2.13-CLI_Reference.pdf) · [FortiOS 7.4.6 CLI Reference](https://fortinetweb.s3.amazonaws.com/docs.fortinet.com/v2/attachments/cb8d6b09-b8b3-11ef-9411-ae1fcf29f169/FortiOS-7.4.6-CLI_Reference.pdf)
- [PAN-OS 11.1 CLI Hierarchy](https://docs.paloaltonetworks.com/ngfw/pan-os-cli-quick-start/cli-command-hierarchy/pan-os-11-1-configure-cli-command-hierarchy) · [PAN-OS NAT Policy Rules](https://docs.paloaltonetworks.com/ngfw/networking/nat/nat-policy-rules)
- [Cisco ASA 9.20 Access Rules](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/access-rules.html) · [ASA 9.20 NAT Basics](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/nat-basics.html)
- [Cisco FMC REST API Quick Start 7.7.0](https://www.cisco.com/c/en/us/td/docs/security/firepower/770/api/fmc/fmc-rest-api-quick-start-770.html)
- [Juniper Junos Security Policy Overview](https://www.juniper.net/documentation/us/en/software/junos/security-policies/topics/concept/policy-overview.html) · [Custom Applications](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/statement/application-edit-applications-srx.html)
- [Check Point Management API v1.8.1](https://sc1.checkpoint.com/documents/latest/APIs/index.html#web/add-address-range~v1.8.1) · [Gaia R81 IPv4 Static Routes](https://sc1.checkpoint.com/documents/R81/WebAdminGuides/EN/CP_R81_Gaia_AdminGuide/Topics-GAG/IPv4-Static-Routes-Gaia-Clish.htm)
