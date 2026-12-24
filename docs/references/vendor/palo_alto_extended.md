# Palo Alto PAN-OS Extended Configuration References

> **Purpose:** Supplemental PAN-OS source-extraction reference for high-value configuration areas identified during the 43-config Palo Alto corpus audit (historical extraction report not present in this repository).
>
> **Baseline authority:** [palo_alto.md](./palo_alto.md) (PAN-OS CLI Quick Start — Version 11.1 & later) and official Palo Alto Networks PAN-OS documentation (`docs.paloaltonetworks.com`).
>
> **Hard rules (from baseline & `AGENTS.md`):**
> - Source input is PAN-OS / Panorama XML only; CLI `set` paths below are the semantic authority for hierarchy and naming.
> - Preserve source scope (`shared`, `vsys`, `device`, Panorama `device-group` / `template` / `template-stack`).
> - Preserve explicit source only; never infer PAN-OS defaults for missing leaves.
> - Never export, log, or persist secrets (passwords, `phash`, PSKs, private keys, bind secrets, RADIUS/TACACS+ shared secrets); record safe presence metadata only (e.g., `Secret Configured = Yes`).

---

## 1. Existing-Model `raw_extra` Promotions (High-Priority)

### 1.1 Layer-3 Interfaces & Subinterfaces (`network interface`)
- **CLI / XML paths:**
  - `network/interface/<type>/entry/layer3` (physical/AE L3 container)
  - `network/interface/<type>/entry/layer3/units/entry` (subinterfaces)
  - `network/interface/tunnel/units/entry`, `network/interface/loopback/units/entry`
- **Official rules for missing `raw_extra` fields:**
  - `comment` (text): Explicit interface/subinterface description.
  - `adjust-tcp-mss`:
    ```text
    set network interface <type> <if> layer3 units <unit> adjust-tcp-mss enable <yes|no>
    set network interface <type> <if> layer3 units <unit> adjust-tcp-mss ipv4-mss-adjustment <40-300>
    set network interface <type> <if> layer3 units <unit> adjust-tcp-mss ipv6-mss-adjustment <60-300>
    ```
  - `ndp-proxy`:
    - XML: `<ndp-proxy><enabled>yes|no</enabled></ndp-proxy>` (IPv6 Neighbor Discovery Proxy, analogous to ARP proxy for NPTv6 / IPv6).
  - `ipv6`:
    - XML: `.../ipv6/enabled`, `.../ipv6/address/entry` (`name=<prefix>`, `enable-on-interface`, `anycast`, `advertise`).
  - `sdwan-link-settings`:
    - Binds an interface/subinterface to an SD-WAN interface profile (`sdwan-interface-profile`) and link-tag/enable state.
- **Additional `SOURCE_ONLY` sub-entries under interfaces:**
  - `.../loopback/units/entry/ip/entry` (IPv4 addresses on loopback units)
  - `.../layer3/units/entry/arp/entry` (static ARP entries: `name=<ip>`, `hw-address`, `interface`)
  - `.../layer3/units/entry/ipv6/address/entry`

### 1.2 IKE Gateway (`network ike gateway`)
- **CLI / XML path:** `config/devices/entry/network/ike/gateway/entry`
- **Official rules for missing `raw_extra` fields:**
  - `disabled` (`yes|no`): Whether the IKE gateway is administratively disabled.
  - `local-address`:
    ```text
    set network ike gateway <name> local-address interface <if-name>
    set network ike gateway <name> local-address ip <ip-address>
    ```
  - `protocol`:
    ```text
    set network ike gateway <name> protocol version <ikev1|ikev2|ikev2-preferred>
    set network ike gateway <name> protocol ikev1 ike-crypto-profile <profile>
    set network ike gateway <name> protocol ikev1 exchange-mode <auto|main|aggressive>
    set network ike gateway <name> protocol ikev2 ike-crypto-profile <profile>
    set network ike gateway <name> protocol ikev2 dpd enable <yes|no>
    ```
  - `protocol-common`:
    ```text
    set network ike gateway <name> protocol-common nat-traversal enable <yes|no>
    set network ike gateway <name> protocol-common fragmentation enable <yes|no>
    set network ike gateway <name> protocol-common passive-mode <yes|no>
    ```

### 1.3 Security & NAT Rules (`rulebase`)
- **Security Rule `hip-profiles`** (`.../rulebase/security/rules/entry/hip-profiles/member`):
  - Matches Host Information Profile (HIP) objects/profiles (`any` or list of HIP profile names) for endpoint posture enforcement.
- **NAT Rule `group-tag`** (`.../rulebase/nat/rules/entry/group-tag`):
  - Explicit tag string used to visually group NAT rules in PAN-OS.
- **App Override Rule `@uuid`** (`.../rulebase/application-override/rules/entry[@uuid]`):
  - Rule UUID attribute; treat consistently with `PANSecurityRule` / `PANNATRule` in `source_accounting.py` (`ignore_rule_uuid`).

### 1.4 GlobalProtect Portal, Gateway & Tunnel Bindings
- **Portal (`.../global-protect/global-protect-portal/entry`):**
  - `portal-config`: Portal authentication, listening interface/IP, SSL/TLS service profile, agent config.
  - `satellite-config`: Large-scale VPN satellite gateway settings.
  - `client-config/configs/entry`: `os`, `source-user`, `save-user-credentials`, `portal-2fa`, `internal-gateway-2fa`, `manual-only-gateway-2fa`, `auto-discovery-external-gateway-2fa`, `mdm-enrollment-port`.
  - `client-config/configs/entry/gateways/external/list/entry` + `priority-rule/entry`:
    ```text
    set global-protect global-protect-portal <portal> client-config configs <cfg> gateways external list <gw> fqdn <fqdn-or-ip>
    set global-protect global-protect-portal <portal> client-config configs <cfg> gateways external list <gw> manual <yes|no>
    set global-protect global-protect-portal <portal> client-config configs <cfg> gateways external list <gw> priority-rule <name> priority <1-100>
    ```
  - `client-config/root-ca/entry`: Trusted root CA certificates pushed to GlobalProtect clients.
- **Gateway (`.../global-protect/global-protect-gateway/entry`):**
  - `roles/entry`: Role-based gateway settings (client IP pools, split-tunneling, DNS/WINS).
  - `remote-user-tunnel` / `remote-user-tunnel-configs/entry`: `os`, `source-user`, tunnel interface, split-tunnel include/exclude routes & domains.
  - `client-auth/entry`: `username-label`, `password-label`, `authentication-message`, `user-credential-or-client-cert-required`.
- **Tunnel Binding (`network/tunnel/global-protect-gateway/entry`):**
  - `local-address`, `ipsec`, `client/ip-pool/member`.
- **GlobalProtect App Crypto Profiles (`SOURCE_ONLY`):**
  - `config/devices/entry/network/ike/crypto-profiles/global-protect-app-crypto-profiles/entry`: Encryption/authentication suites for GlobalProtect IPSec client tunnels.

---

## 2. `SOURCE_ONLY` Domains Worth Adding Typed Support For

### 2.1 Dynamic Routing — BGP (`network virtual-router <vr> protocol bgp`)
- **VR `admin-dists` bug note:** `<admin-dists/>` (empty tag) is valid in PAN-OS XML when no custom administrative distances are overridden; extraction must accept empty string/element as `{}` / `None`.
- **`routing-options`** (currently `raw_extra` on `bgp`):
  - `graceful-restart/enable`, `as-format <2-byte|4-byte>`, `med/always-compare-med`, `aggregate/aggregate-med`, `reflector-cluster-id`.
- **Peer Groups (`.../bgp/peer-group/entry` & `.../peer/entry`):**
  ```text
  set network virtual-router <vr> protocol bgp peer-group <pg> enable <yes|no>
  set network virtual-router <vr> protocol bgp peer-group <pg> type <ebgp|ibgp>
  set network virtual-router <vr> protocol bgp peer-group <pg> import-policy [ <rules> ]
  set network virtual-router <vr> protocol bgp peer-group <pg> export-policy [ <rules> ]
  set network virtual-router <vr> protocol bgp peer-group <pg> peer <peer-name> ...
  ```
- **Redistribution Rules (`.../bgp/redist-rules/entry`):**
  ```text
  set network virtual-router <vr> protocol bgp redist-rules <name> address-family-identifier <ipv4|ipv6>
  set network virtual-router <vr> protocol bgp redist-rules <name> enable <yes|no>
  set network virtual-router <vr> protocol bgp redist-rules <name> set-origin <igp|egp|incomplete>
  set network virtual-router <vr> protocol bgp redist-rules <name> set-metric <val>
  set network virtual-router <vr> protocol bgp redist-rules <name> set-local-preference <val>
  set network virtual-router <vr> protocol bgp redist-rules <name> set-community [ <val> ]
  ```
- **Import & Export Policies (`.../bgp/policy/import/rules/entry`, `.../bgp/policy/export/rules/entry`):**
  ```text
  set network virtual-router <vr> protocol bgp policy <import|export> rules <rule> enable <yes|no>
  set network virtual-router <vr> protocol bgp policy <import|export> rules <rule> used-by [ <peer-group> ]
  set network virtual-router <vr> protocol bgp policy <import|export> rules <rule> match route-table <unicast|multicast|both>
  set network virtual-router <vr> protocol bgp policy <import|export> rules <rule> match address-prefix [ <prefix> ]
  set network virtual-router <vr> protocol bgp policy <import|export> rules <rule> action <allow|deny>
  ```
- **Auth & Dampening Profiles:**
  - `.../bgp/auth-profile/entry` (**secret rule:** never export BGP MD5 auth key; record `Secret Configured = Yes` only).
  - `.../bgp/dampening-profile/entry`.

### 2.2 Dynamic Routing — OSPF (`network virtual-router <vr> protocol ospf`)
- **Areas (`.../ospf/area/entry`):**
  ```text
  set network virtual-router <vr> protocol ospf area <area-id> type <normal|stub|nssa>
  set network virtual-router <vr> protocol ospf area <area-id> interface <if-name> ...
  set network virtual-router <vr> protocol ospf area <area-id> range <prefix> advertise <yes|no>
  ```
- **Export Rules (`.../ospf/export-rules/entry`):**
  ```text
  set network virtual-router <vr> protocol ospf export-rules <name> metric <val>
  set network virtual-router <vr> protocol ospf export-rules <name> path-type <ext-1|ext-2>
  ```

### 2.3 SSL Decryption & Certificate Profiles (`shared`)
- **SSL Decrypt (`config/shared/ssl-decrypt`):**
  ```text
  set shared ssl-decrypt forward-trust-certificate <rsa|ecdsa> <cert-name>
  set shared ssl-decrypt forward-untrust-certificate <rsa|ecdsa> <cert-name>
  set shared ssl-decrypt trusted-root-CA [ <cert-names> ]
  set shared ssl-decrypt ssl-exclude-cert <name> exclude <yes|no>
  set shared ssl-decrypt ssl-exclude-cert <name> description <text>
  ```
- **Certificate Profile (`config/shared/certificate-profile/entry` & `.../CA/entry`):**
  - Defines trusted CA list, OCSP/CRL revocation checks, and username field extraction for client cert auth.

### 2.4 File Blocking Profile Rules (`profiles/file-blocking/entry/rules/entry`)
- Parent `PANFileBlockingProfile` is extracted, but its rule entries are currently `SOURCE_ONLY`:
  ```text
  set profiles file-blocking <profile> rules <rule-name> application [ <apps> ]
  set profiles file-blocking <profile> rules <rule-name> file-type [ <types> ]
  set profiles file-blocking <profile> rules <rule-name> direction <both|download|upload>
  set profiles file-blocking <profile> rules <rule-name> action <alert|block|continue>
  ```

### 2.5 High Availability — Active-Active Virtual Addresses
- **XML / CLI path:** `config/devices/entry/deviceconfig/high-availability/group/mode/active-active/virtual-address/entry` (and `.../ip/entry`)
  ```text
  set deviceconfig high-availability group mode active-active virtual-address <if-name> ip <ip-address> ...
  ```
- Used for floating/shared gateway IPs and HA3 session-owner/load-balancing in Active/Active HA clusters.

### 2.6 Authentication & Log Server Sub-Entries (`shared` / `vsys`)
- **Auth Server Profiles:** `config/shared/server-profile/{ldap,tacplus,radius,kerberos,mfa-server-profile}/entry/server/entry`
  - Parent profiles are typed, while individual `server/entry` children (hostname/IP, port) are `SOURCE_ONLY`.
  - **Secret rule:** Never export `secret` / `bind-password`; record presence metadata only.
- **Email Log Server Entries:** `config/shared/log-settings/email/entry/server/entry` (SMTP gateway, port, from/to addresses).

### 2.7 Management Permitted IPs, QoS & User-ID Collector
- **Interface Management Permitted IPs:** `.../network/profiles/interface-management-profile/entry/permitted-ip/entry`
- **QoS:** `.../network/qos/interface/entry/{regular-traffic,tunnel-traffic}/groups/entry` and `.../network/qos/profile/entry/class/entry`
- **User-ID Collector:** `.../vsys/entry/user-id-collector` (`server-monitor/entry`, `include-exclude-network/entry`)
- **System Settings:** `.../deviceconfig/system/update-schedule` (content/AV/WildFire/threat update schedules)

### 2.8 Panorama scope and explicit interface settings

The source report retains device-group parents, device and VSYS assignments, reference templates, and ordered template-stack members. Template order matters when settings overlap. Configuration remains owned by its original scope. See [PAN-OS 10.1 Device Groups](https://docs.paloaltonetworks.com/ngfw/help/10-1/panorama-web-interface/panorama-device-groups), [device-group assignments](https://docs.paloaltonetworks.com/panorama/administration/manage-firewalls/manage-device-groups/add-a-device-group), and [PAN-OS 10.1 Template Stacks](https://docs.paloaltonetworks.com/ngfw/help/10-1/panorama-web-interface/panorama-templates/template-stacks).

Security rule targets retain explicit device, VSYS, tag, and negation selections. A configured target requires migration review. See [PAN-OS 10.1 Security Policy Rule](https://docs.paloaltonetworks.com/ngfw/help/10-1/policies/policies-security/building-blocks-in-a-security-policy-rule).

The report extracts explicitly configured IPv6 router advertisement enablement, aggregate LACP settings, and virtual-wire LLDP enablement. Other settings remain in source evidence. See [PAN-OS 10.1 Aggregate Ethernet](https://docs.paloaltonetworks.com/ngfw/help/10-1/network/network-interfaces/aggregate-ethernet-ae-interface), [Aggregate Ethernet Group](https://docs.paloaltonetworks.com/ngfw/help/10-1/network/network-interfaces/aggregate-ethernet-ae-interface-group), and [Virtual Wire Interface](https://docs.paloaltonetworks.com/ngfw/help/10-1/network/network-interfaces/virtual-wire-interface).

Device setup reports explicit session rematch, GTP, and SCTP settings. TACACS+ reports the single-connection setting. See [Session Settings](https://docs.paloaltonetworks.com/ngfw/help/10-1/device/device-setup-session/session-settings), [Management Settings](https://docs.paloaltonetworks.com/ngfw/help/10-1/device/device-setup-management), and [TACACS+ Server Profiles](https://docs.paloaltonetworks.com/ngfw/help/10-1/device/device-server-profiles-tacacs).

Custom-logo data remains source evidence. The [XML API import reference](https://docs.paloaltonetworks.com/ngfw/api/pan-os-xml-api-request-types-and-actions/import-files-api) identifies custom logos as imported files. The report does not reconstruct or deploy them. Authorization codes and password hashes are redacted and only their configured presence is reported.

---

## 3. Low-Value `SOURCE_ONLY` Noise (Do Not Prioritize)
The following paths are operational/GUI/reporting catalog data rather than firewall policy or network topology:
- `config/shared/application-status/entry` (App-ID catalog enable/disable state)
- `config/shared/report-group/...`, `config/shared/pdf-summary-report/...`, `config/shared/reports/entry`, `config/shared/email-scheduler/entry`
- `.../gp-app-config/config/entry` (GlobalProtect client app UI key-value pairs)
- `config/shared/content-preview/...`, `.../saved-log-query/...`
- Non-PAN-OS XML inputs (e.g., `Watson cav.xml` with `config/exclude_all`, `config/registered_domain`)
