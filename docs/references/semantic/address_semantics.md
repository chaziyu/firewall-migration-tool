# Address semantics evidence

This registry documents vendor-specific interpretation. The established FortiGate IPv4 defaults are used for report presentation across releases, including when the firmware version is missing. Other defaults remain limited to the cited versions and selectors.

| ID | Vendor and scope | Evidence | Use |
| --- | --- | --- | --- |
| FG-7.6.1-ADDRESS-TYPE-DEFAULT | FortiOS 7.6.1, `config firewall address` | [CLI reference](https://docs.fortinet.com/document/fortigate/7.6.1/cli-reference/306021697/config-firewall-address) | `ipmask` is the default address type for this section. |
| FG-7.6.6-ADDRESS6-TYPE-DEFAULT | FortiOS 7.6.6, `config firewall address6` | [CLI reference](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/137851815/config-firewall-address6) | `ipprefix` is the default address type for this section. |
| FG-7.4.10-ADDRESS6-TYPE-DEFAULT | FortiOS 7.4.10, `config firewall address6` | [CLI reference](https://docs.fortinet.com/document/fortigate/7.4.10/cli-reference/137851815/config-firewall-address6) | `ipprefix` is the default address type for this section. |
| PAN-11.1-ADDRESS-TYPES | PAN-OS 11.1 address objects | [Address Objects](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-address-object-to-represent-ip-addresses/address-objects), [Create an Address Object](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-address-object-to-represent-ip-addresses/create-an-address-object) | Defines the four address selectors, allowed families, wildcard mask syntax and wildcard policy context. |

FortiGate IPv4 address defaults no longer require an exact firmware version; IPv6 default recognition remains exact-version only. Generic IPv4 evidence IDs indicate the presentation policy extrapolates from the cited releases rather than asserting that the specific installed firmware was verified. PAN-OS wildcard masks remain unverified for matching until a vendor-specific matcher is implemented and tested.

## IPv4 subnet defaults

Omitted IPv4 subnet values are evaluated with no conflicting selector, unknown source fields or explicitly missing subnet. Raw values remain absent. System-managed objects retain runtime-dependent resolution; a default subnet is not a live membership claim. The report-only default does not change migration generation or packet matching. The generic IDs `FG-IPV4-ADDRESS-TYPE-DEFAULT` and `FG-IPV4-ADDRESS-SUBNET-DEFAULT` refer to the shared IPv4 defaults documented below, not to verification of an uncited firmware release.

| Evidence ID | CLI reference | Default |
| --- | --- | --- |
| FG-6.4.10-ADDRESS-SUBNET-DEFAULT; FG-6.4.10-ADDRESS-TYPE-DEFAULT | [FortiOS 6.4.10](https://docs.fortinet.com/document/fortigate/6.4.10/cli-reference/250620) | ipmask; 0.0.0.0/0 |
| FG-7.2.0-ADDRESS-SUBNET-DEFAULT; FG-7.2.0-ADDRESS-TYPE-DEFAULT | [FortiOS 7.2.0](https://docs.fortinet.com/document/fortigate/7.2.0/cli-reference/257620/config-firewall-address) | ipmask; 0.0.0.0/0 |
| FG-7.4.10-ADDRESS-SUBNET-DEFAULT; FG-7.4.10-ADDRESS-TYPE-DEFAULT | [FortiOS 7.4.10](https://docs.fortinet.com/document/fortigate/7.4.10/cli-reference/306021697/config-firewall-address) | ipmask; 0.0.0.0/0 |
| FG-7.6.1-ADDRESS-SUBNET-DEFAULT | [FortiOS 7.6.1](https://docs.fortinet.com/document/fortigate/7.6.1/cli-reference/306021697/config-firewall-address) | ipmask; 0.0.0.0/0 |
| FG-7.6.6-ADDRESS-SUBNET-DEFAULT; FG-7.6.6-ADDRESS-TYPE-DEFAULT | [FortiOS 7.6.6](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/306021697/config-firewall-address) | ipmask; 0.0.0.0/0 |
