# Address semantics evidence

This registry limits verified defaults and vendor-specific interpretation to the cited versions and selectors. It does not prove that another release behaves the same way.

| ID | Vendor and scope | Evidence | Use |
| --- | --- | --- | --- |
| FG-7.6.1-ADDRESS-TYPE-DEFAULT | FortiOS 7.6.1, `config firewall address` | [CLI reference](https://docs.fortinet.com/document/fortigate/7.6.1/cli-reference/306021697/config-firewall-address) | `ipmask` is the default address type for this section. |
| FG-7.6.6-ADDRESS6-TYPE-DEFAULT | FortiOS 7.6.6, `config firewall address6` | [CLI reference](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/137851815/config-firewall-address6) | `ipprefix` is the default address type for this section. |
| FG-7.4.10-ADDRESS6-TYPE-DEFAULT | FortiOS 7.4.10, `config firewall address6` | [CLI reference](https://docs.fortinet.com/document/fortigate/7.4.10/cli-reference/137851815/config-firewall-address6) | `ipprefix` is the default address type for this section. |
| PAN-11.1-ADDRESS-TYPES | PAN-OS 11.1 address objects | [Address Objects](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-address-object-to-represent-ip-addresses/address-objects), [Create an Address Object](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/use-address-object-to-represent-ip-addresses/create-an-address-object) | Defines the four address selectors, allowed families, wildcard mask syntax and wildcard policy context. |

FortiGate default recognition is exact-version only. When the source version is absent or outside this table, a value may still be classified from unambiguous structure, but its origin is `inferred`. PAN-OS wildcard masks remain unverified for matching until a vendor-specific matcher is implemented and tested.

## IPv4 subnet defaults

Omitted IPv4 subnet values are evaluated only for the exact documented releases, with no conflicting selector or unknown source fields. Raw values remain absent. System-managed objects retain runtime-dependent resolution; a default subnet is not a live membership claim.

| Evidence ID | CLI reference | Default |
| --- | --- | --- |
| FG-6.4.10-ADDRESS-SUBNET-DEFAULT; FG-6.4.10-ADDRESS-TYPE-DEFAULT | [FortiOS 6.4.10](https://docs.fortinet.com/document/fortigate/6.4.10/cli-reference/250620) | ipmask; 0.0.0.0/0 |
| FG-7.2.0-ADDRESS-SUBNET-DEFAULT; FG-7.2.0-ADDRESS-TYPE-DEFAULT | [FortiOS 7.2.0](https://docs.fortinet.com/document/fortigate/7.2.0/cli-reference/257620/config-firewall-address) | ipmask; 0.0.0.0/0 |
| FG-7.4.10-ADDRESS-SUBNET-DEFAULT; FG-7.4.10-ADDRESS-TYPE-DEFAULT | [FortiOS 7.4.10](https://docs.fortinet.com/document/fortigate/7.4.10/cli-reference/306021697/config-firewall-address) | ipmask; 0.0.0.0/0 |
| FG-7.6.1-ADDRESS-SUBNET-DEFAULT | [FortiOS 7.6.1](https://docs.fortinet.com/document/fortigate/7.6.1/cli-reference/306021697/config-firewall-address) | ipmask; 0.0.0.0/0 |
| FG-7.6.6-ADDRESS-SUBNET-DEFAULT; FG-7.6.6-ADDRESS-TYPE-DEFAULT | [FortiOS 7.6.6](https://docs.fortinet.com/document/fortigate/7.6.6/cli-reference/306021697/config-firewall-address) | ipmask; 0.0.0.0/0 |
