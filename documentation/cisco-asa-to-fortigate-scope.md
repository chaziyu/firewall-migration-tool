# Cisco ASA to FortiGate Conversion Scope (`cisco_asa_to_fortigate`)

Proposed job scope, semantic boundaries, design pitfalls, and implementation checklist for a directional **Cisco ASA → FortiGate** migration pair.

> **Status**: Proposed scope (not yet implemented). See [Migration Support Matrix](migration-support-matrix.md) for currently implemented pairs.

---

## 1. Target Baseline & Contract

- **Source Scope**: Single routed Cisco ASA context (ASA 8.3+ / 9.x syntax; multi-context configurations require selecting one explicit context and must never merge contexts).
- **Target Baseline**: FortiOS 7.4.6, NAT operating mode, profile-based NGFW, **Central NAT mode** (`set central-nat enable` declared or verified on target, never mutated by generated CLI). Central NAT aligns cleanly with ASA's decoupled NAT table and post-8.3 real-IP ACL matching.
- **Emitted Artifacts**: `fortigate_config.conf`, `migration_report.json`, `migration_decisions.json`, `target_mapping.yaml`, and reviewed ZIP bundle (`deployment_available=False`, `export_is_complete_migration=false`).
- **Dispositions**: `CREATE`, `CONFIGURE`, `REUSE`, and `BLOCK` with deterministic dependency closure and optional native FortiGate `.conf` destination comparison.

---

## 2. Recommended Phased Job Scope

### Phase 1 — Core Objects, Topology, Routing & ACLs (MVP)

| Domain | Cisco ASA Source | FortiGate Target (FortiOS 7.4.6) | Key Conversion Rules & Guardrails |
| :--- | :--- | :--- | :--- |
| **Network Objects** | `object network` (`host`, `subnet`, `range`, `fqdn`) | `config firewall address` (`ipmask`, `iprange`, `fqdn`) | IPv4 first; optional explicit IPv6 (`config firewall address6`); deterministic name sanitization and collision checks. |
| **Network Groups** | `object-group network` (including nested groups and inline `network-object`) | `config firewall addrgrp` | Synthesize named child address objects for inline literals; block cyclic or unresolved references. |
| **Service Objects & Groups** | `object service`, `object-group service` (TCP/UDP/ICMP/protocol), `object-group protocol` | `config firewall service custom` & `config firewall service group` | Map ASA named ports (`www`, `https`, `ssh`, etc.) via an explicit lookup table; split mixed TCP+UDP or multi-port entries cleanly; preserve source-port matches when present. |
| **Interfaces & VLANs** | Physical `interface`, VLAN subinterfaces (`vlan <id>`), `nameif`, `ip address`, `shutdown` | `config system interface` (`portN`, `type vlan`, `vdom`, `ip`, `status`) | Require explicit operator port mapping (e.g., `GigabitEthernet0/1 → port1`); map `nameif` to `alias` or `config system zone`. |
| **Static Routes** | `route <nameif> <dst> <mask> <gw> [<metric>]` | `config router static` | Resolve `<nameif>` via mapped target interface; preserve administrative distance; block SLA-tracked routes or unmapped interfaces. |
| **Schedules** | `time-range` (`absolute`, `periodic`) | `config firewall schedule onetime` / `recurring` | Require confirmed timezone match; block complex multi-window periodic ranges that do not map 1:1. |
| **Security Policies (ACLs)** | `access-list` extended + `access-group <acl> in interface <nameif>` | `config firewall policy` (ordered, per VDOM) | ASA ACLs are ingress-only (`srcintf` known, `dstintf` implicit). Resolve `dstintf` via route-table proof when deterministic, or require explicit operator mapping / `any` opt-in; preserve rule order, `permit`/`deny`, and `log`; convert `remark` to `comments`; represent `inactive` rules as `status disable`. |

### Phase 2 — NAT (High Complexity, High Value)

Leverages existing `ASADerivedViews.nat` (`transform.nat`: `rules`, `source_nat_pools`, `vips`) in `src/fwmigrate/vendors/cisco_asa/derived.py`:

| ASA NAT Type | FortiGate Target (Central NAT Mode) | Scope & Guardrails |
| :--- | :--- | :--- |
| **Dynamic PAT (Interface / Pool)** (`nat (in,out) dynamic interface` or `dynamic <obj>`) | `config firewall central-snat-map` + `config firewall ippool` (`overload`) | Support both Object NAT (Auto-NAT) and Manual NAT (`section 1` / `section 3`). Flatten ASA's 3-section precedence (Manual Section 1 → Auto-NAT → Manual Section 3) into deterministic top-down Central SNAT ordering. |
| **Static 1:1 NAT & Static PAT** (`nat (in,out) static <mapped> [service ...]`) | `config firewall vip` (`static-nat`, optional `portforward enable`) + `central-snat-map` for outbound symmetry | Map `no-proxy-arp` to `arp-reply disable` explicitly; warn or block on overlapping VIPs or unverified proxy-ARP expectations. |
| **Identity NAT (NAT Exemption)** (`nat (in,out) source static A A destination static B B`) | `central-snat-map` with `set nat disable` (placed above dynamic SNAT rules) | Essential for ASA migrations because Site-to-Site VPN traffic commonly relies on Identity NAT to exempt traffic from outbound PAT. |
| **Twice NAT (Combined SNAT + DNAT)** | `vip` + `central-snat-map` (only when deterministic and disjoint) | Start conservative: block complex bidirectional or ambiguous Twice NAT with clear manual guidance until proven. |

### Phase 3 — Site-to-Site IPsec VPN & Target Comparison

- **Site-to-Site IPsec VPN** (using existing `ASADerivedViews.vpn` / `transform.vpn`):
  - Convert IKEv1/IKEv2 crypto proposals, lifetimes, DH groups, PFS, peer IP, and proxy-IDs (interesting-traffic ACLs) to route-based `vpn ipsec phase1-interface` + `phase2-interface` + static routes to the tunnel interface.
  - **Secret boundary**: Never emit PSKs or private keys; emit redacted/manual placeholders and record requirements in `migration_decisions.json`.
- **Target FortiGate `.conf` Comparison**:
  - Follow the `palo_alto_to_fortigate` comparison/profile pattern: `REUSE` exact address/service/VIP matches, `CONFIGURE` only verified unreferenced `0.0.0.0 0.0.0.0` ports, and `BLOCK` on conflicting definitions or populated policy tables.

---

## 3. Explicit "Keep Manual / Block" Boundaries

Consistent with `AGENTS.md` (never guess missing ownership, fill undocumented defaults, or silently rewrite semantics):

- **ASA Security-Level Implicit Traffic**: Traffic allowed solely by `high-level → low-level` interface security levels without an explicit `access-group` ACL (surface as `MANUAL` for explicit operator review).
- **Egress ACLs (`access-group ... out`) & Global ACL (`access-group ... global`)**: Block or require explicit review due to non-trivial interaction with per-interface implicit denies.
- **MPF / L7 Inspection (`class-map`, `policy-map`, `service-policy`, `inspect ...`)**: Report as `MANUAL` with FortiGate guidance (`protocol-options`, `session-helper`, `application-list`), never auto-translate.
- **AnyConnect / Clientless SSL-VPN / WebVPN / DAP / Group Policies**: Report as `MANUAL`.
- **Dynamic Routing** (OSPF, BGP, EIGRP, RIP, PBR), **Failover / HA / Clustering**, **Transparent Firewall mode**, **Multi-Context System/Admin config**, **AAA / TACACS+ / RADIUS / Local Users**, and **Management plane** (SNMP, syslog, SSH/HTTP/ASDM access).

---

## 4. Top 4 Semantic Pitfalls to Design Around

1. **ASA 8.3+ Real IP in ACLs vs. FortiGate Policy Matching**: On ASA 8.3+, ingress ACLs match the **real (post-DNAT) destination IP**. In FortiGate **Central NAT mode**, firewall policies also match the **real (post-DNAT) IP**, whereas Policy NAT mode requires referencing VIP objects in policies. Targeting Central NAT avoids breaking 1:1 ACL translation.
2. **Ingress-Only ACLs vs. Dual-Interface Policies**: ASA `access-group` defines `srcintf` only. Use `transform.routes` to prove `dstintf` when unambiguous, and require explicit operator confirmation when destinations span multiple routes or hit `0.0.0.0/0` rather than silently emitting `dstintf any`.
3. **3-Section NAT Evaluation Order**: ASA evaluates **Section 1 (Manual) → Section 2 (Object/Auto-NAT sorted by specificity) → Section 3 (Manual after-auto)**; FortiGate Central SNAT is strictly **top-down first-match**. The planner must flatten ASA precedence deterministically.
4. **Object Naming Limits & Illegal Characters**: ASA names (up to 64 characters) may use characters or lengths that conflict with FortiOS rules; enforce deterministic bounded naming and collision detection (mirroring `palo_alto_to_fortigate/naming.py`).

---

## 5. Repo Implementation & Verification Checklist

1. **Restore ASA Vendor Tests**: Add focused unit tests under `tests/vendors/cisco_asa/` for `parser`, `acl_relationships`, `transform.nat`, `transform.routes`, and `transform.vpn`.
2. **Conversion Package**: Add `src/fwmigrate/conversion/cisco_asa_to_fortigate/` following the pair architecture and isolation boundaries used by `palo_alto_to_fortigate/` (sharing only pure FortiOS target schema/rendering utilities if approved).
3. **Web, CLI & UI Wiring**:
   - Register the pair in `src/fwmigrate/conversion/` and CLI `fwmigrate migrate`.
   - Add `src/fwmigrate/web_api/cisco_asa_to_fortigate.py` and wire it into `src/frontend/src/features/migration/`.
   - Upgrade `src/frontend/src/features/source/autoDetect.ts` (and backend source detection if applicable) so ASA `.cfg`/`.txt` files are not misclassified as FortiGate.
4. **End-to-End Tests**: Add tests across the full path (`ASA .cfg → VendorConfig → ASADerivedViews → MigrationPlan → fortigate_config.conf + migration_report.json`) covering object groups, ACL ordering, Central SNAT + VIP + Identity NAT, route-derived `dstintf`, secret redaction, and fail-closed blockers.
