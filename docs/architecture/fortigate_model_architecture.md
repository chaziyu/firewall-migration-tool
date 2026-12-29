# FortiGate source model architecture

`FortiGateConfig` owns the extracted source collections. Leaf models preserve
FortiOS values, scope, source identity, explicit and unset fields, and raw
evidence. Extraction writes the source model before relationships, transforms,
validation and presentation consume it.

## Address families

VIPs, VIP groups, IP pools and DHCP servers each have one authoritative
collection. Their IPv4 and IPv6 variants remain distinct concrete models.
The `address_family` discriminator identifies the native family and is
structural metadata. A CLI setting with the same name stays in raw evidence.
Mixed-family mapping input must provide the discriminator.

Extraction preserves order within each native section. Family-specific
readers use the read-only projections in `transform/address_families.py`.
Reports project IPv4 before IPv6 where the previous output used that order.
Reference kinds and scope remain separate for each family. A matching name
alone does not establish a cross-family reference.

Collection snapshots store sanitized vendor source text and reconstruct the
model on import. They do not persist the source model's collection keys.
Report section IDs and Excel columns remain independent of model field names.
IPv6 address templates and protocol-specific settings remain separate.
