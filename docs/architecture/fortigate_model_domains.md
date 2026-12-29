# FortiGate source model domains

The source model records explicit FortiOS configuration evidence. Extraction owns
syntax and source structure. Relationships, transforms and validation consume the
model without modifying it. See the [backend architecture](backend.md).

## Ownership

- `common/` owns source evidence, scope and identity contracts.
- `objects/` owns addresses, services, schedules and reusable object records.
- `nat/` owns VIPs, pools and central SNAT records.
- `network/` owns interfaces, zones, DHCP, SD-WAN and traffic shaping.
- `routing/` owns static, policy, multicast and dynamic routing records.
- `switching/` and `wireless/` own switch and wireless configuration records.
- `firewall/` owns forwarding, local-in, proxy, DoS and multicast policies.
- `security/` owns inspection profiles and their nested records.
- `vpn/` owns IPsec, IKE and SSL VPN source records.
- `system/` owns administration, system settings and operational configuration.
- `identity/` owns authentication, users and identity servers.
- `logging/` owns logging destinations, settings and threat weights.
- `certificates/` owns certificate and cryptographic credential metadata.
- `automation/` owns automation actions, triggers and stitches.

`model/config.py` defines the `FortiGateConfig` root. Each domain has a `config.py`
aggregate that owns its source collections. Consumers import classes from their
owning leaf module. The aggregates retain source collection order and types.
See [model architecture](fortigate_model_architecture.md) for the ownership mapping.

See [model naming](fortigate_model_naming.md) for the approved names and
the public package export boundary. Flat runtime collections are retired.

## Dependencies

Domain models may reference common contracts and the specific models required by
their fields. Common contracts must not depend on domain models. Models must not
import extraction, relationships, transforms, validation or presentation code.
Keep source evidence and unknown syntax intact. Derived semantics belong outside
the model.
