# Technical References

Vendor-specific evidence is scoped to the versions and selectors cited in each document; it is not a declaration of implemented product capabilities. Preserve native semantics and mark unverified behavior explicitly.

| Vendor | Configuration evidence |
| --- | --- |
| FortiGate | [FortiOS CLI](vendor/fortigate.md) |
| Palo Alto | [PAN-OS CLI](vendor/palo_alto.md), [extended configuration](vendor/palo_alto_extended.md) |
| Cisco ASA | [ASA](vendor/cisco_asa.md) |
| Cisco FTD | [FTD / FMC](vendor/cisco_ftd.md) |
| Juniper SRX | [Junos](vendor/juniper_srx.md) |
| Check Point | [R81 / Management API / Gaia](vendor/checkpoint.md) |

[Address semantics evidence](semantic/address_semantics.md) records exact-version rules. Do not infer defaults from unrelated versions. Security and secret handling rules remain mandatory. Preserve source citations, versions, syntax and evidence when editing references.
