# Cisco ASA to FortiGate (`cisco_asa_to_fortigate`)

Deterministic, semantic-aware, fail-closed migration engine from Cisco ASA (8.3+ / 9.x) to **FortiOS 7.4.6** (NAT/Route mode, Central NAT enabled).

## Target Capability Reference (FortiOS 7.4.6)

| Feature | Target Version | Supported Fields / Limits | Restrictions & Guardrails | Verification Status |
|---|---|---|---|---|
| `firewall address` / `address6` | 7.4.6 | `ipmask`, `iprange`, `fqdn`, `ip6`; max name 79 | No silent conversion of IPv6/unresolved to `all` | Verified against FortiOS 7.4.6 CLI reference |
| `firewall addrgrp` / `addrgrp6` | 7.4.6 | `member`; max name 79 | Single address family per group; cyclic/mixed groups blocked | Verified |
| `firewall service custom` / `group` | 7.4.6 | `TCP/UDP/SCTP`, `ICMP`, `ICMP6`, `IP`; `dst:src`; max name 79 | Multi-pair source/dest services split into custom services + group | Verified |
| `firewall schedule` (`onetime`/`recurring`/`group`) | 7.4.6 | `start`, `end`, `day`; max name 31 | No fallback to `always`; intersection of abs+periodic blocked | Verified |
| `system interface` / `system zone` | 7.4.6 | `physical`, `vlan`, `ip`, `alias`, `status down`; interface max 15, zone max 35 | Preserves `shutdown`; no auto `allowaccess`; checks reference index | Verified |
| `router static` / `static6` | 7.4.6 | `dst`, `gateway`, `device`, `distance`, `blackhole` | SLA-tracked, tunneled, dynamic routing flagged/blocked | Verified |
| `firewall policy` | 7.4.6 | `srcintf`, `dstintf`, `srcaddr`, `dstaddr`, `action`, `schedule`, `service`, `logtraffic`, `status`; name max 35 | Ingress ACLs only; requires egress proof; never defaults to `dstintf any` | Verified |
| `firewall central-snat-map` / `ippool` / `vip` | 7.4.6 | Central NAT enabled required; `overload`, `one-to-one`, `static-nat`, `portforward` | 3-section ASA order flattened; Dynamic NAT w/o PAT & coupled Twice NAT blocked | Verified |
| `vpn ipsec phase1-interface` / `phase2-interface` | 7.4.6 | Route-based IKEv1/IKEv2 PSK static peer; selectors; tunnel routes | Remote Access & certs manual; PSKs never emitted (`MANUAL_PSK_REQUIRED`) | Verified |
| `ikev2_separate_prf` / `central_snat_sctp_port_range` | 7.4.6 | — | Marked `UNVERIFIED_CAPABILITY`; not auto-emitted | `UNVERIFIED_CAPABILITY` |

## Limitations & Remaining Manual Boundaries

- **Device Integration**: `DEVICE_INTEGRATION_NOT_RUN` (offline generation & bounded packet-flow simulation verified; no live ASA/FortiGate hardware execution in this repository).
- **CLI Atomicity**: FortiOS `.conf` script execution is non-transactional; partial execution on device error must be mitigated via backup & staged review.
- **Unsupported / Manual ASA Features**: Transparent mode, Global/Outbound ACLs, MPF/L7 inspection, AnyConnect/SSL-VPN, OSPF/BGP/EIGRP dynamic routing, HA/Failover, AAA/management plane.
