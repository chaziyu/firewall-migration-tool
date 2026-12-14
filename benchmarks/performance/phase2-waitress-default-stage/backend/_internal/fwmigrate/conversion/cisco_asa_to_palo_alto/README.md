# Cisco ASA to Palo Alto PAN-OS (`cisco_asa_to_palo_alto`)

Independent, deterministic, fail-closed migration engine from Cisco ASA (8.3+ / 9.x) to **PAN-OS 11.1** (standalone VSYS, `.set` CLI output). Does not import any other conversion pair.

## Target Capability Reference (PAN-OS 11.1)

| Feature | Target Version | Supported Fields / Limits | Restrictions & Guardrails | Verification Status |
|---|---|---|---|---|
| `address` / `address-group` | 11.1 | `ip-netmask`, `ip-range`, `fqdn`, `static`; max name 63 | No fallback to `any`; cyclic/unresolved groups blocked | Verified against PAN-OS 11.1 admin guide |
| `service` / `service-group` | 11.1 | Single `tcp`/`udp` per service; max name 63 | Mixed TCP+UDP split; non-TCP/UDP mapped only to verified apps (`icmp`, `gre`, `ipsec-esp`, `ipsec-ah`, `ospf`) | Verified |
| `schedule` | 11.1 | `non-recurring`, `recurring weekly`; max name 31 | Complex intersections / cross-midnight blocked (`MANUAL_REQUIRED`) | Verified |
| `interface` / `zone` / `virtual-router` | 11.1 | L3 ethernet/VLAN subinterfaces, `layer3` zones, VR static routes (`admin-dist` 10–240; ASA `1` → `10`) | Detects security-level collapse (`POLICY_MATCH_EXPANSION`); physical `shutdown` emits `link-state down`, subinterface `shutdown` blocked | Verified |
| `nat-rule` | 11.1 | `dynamic-ip-and-port`, `destination-translation` (with `translated-port`), `no-nat` | Preserves ASA 3-section precedence; Dynamic NAT w/o PAT & coupled Twice NAT blocked | Verified |
| `security-rule` | 11.1 | Pre-NAT addresses, Post-NAT destination zone, `application any` for port-based TCP/UDP, single global ACL fallback, optional implicit security-level rules | Reconciled via `TranslationIndex`; blocks earlier DENY overlap & unproven egress; outbound ACLs blocked | Verified |
| `ike-gateway` / `ipsec-tunnel` | 11.1 | IKE/IPsec crypto profiles, `tunnel.N`, proxy-ids, VR routes, `sysopt connection permit-vpn` tunnel rule awareness | Remote Access, certs & `vpn-filter` manual; PSK never emitted (`MANUAL_PSK_REQUIRED`) | Verified |
| `sctp_service_object_set_syntax` | 11.1 | — | Marked `UNVERIFIED_CAPABILITY` | `UNVERIFIED_CAPABILITY` |

## Limitations

- **Device Integration**: `DEVICE_INTEGRATION_NOT_RUN`.
- **Panorama**: Device Group and Template managed targets are blocked (`management_mode="standalone"` only).
- **CLI Atomicity**: `.set` scripts must be validated with `commit check` / candidate commit before activation.
