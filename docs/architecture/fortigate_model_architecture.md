# FortiGate source model architecture

`FortiGateConfig` owns domain aggregates. Each aggregate owns its extracted source collections. Leaf models preserve
FortiOS values, scope, source identity, explicit and unset fields, and raw
evidence. Extraction writes the source model before relationships, transforms,
validation and presentation consume it.

## Domain ownership

The root contains `system`, `network`, `routing`, `firewall`, `objects`,
`nat`, `vpn`, `security`, `identity`, `switching`, `wireless`, `logging`,
`certificates` and `automation`. For example, addresses live in
`config.objects.addresses` and policies in `config.firewall.firewall_policies`.
The checked ownership mapping is in
[model/_collections.py](../../src/fwmigrate/vendors/fortigate/model/_collections.py).
Domain aggregates retain the original list and tuple types. Source inventory
and extraction metadata remain on the extraction result.

Temporary flat accessors return the authoritative collections. The root
accepts legacy flat constructor input during consumer migration and rejects
conflicting flat and nested input. The root `certificates` attribute is an
aggregate, so certificate records live in `config.certificates.certificates`.
The accessors do not appear in model schemas or serialization. Extraction,
relationships, transforms, validation, reporting and conversion now use domain
paths. The temporary accessors remain only for the final compatibility audit.
The consumer tests run representative pipelines with those accessors removed.

Public report keys remain stable. The Web report maps section IDs to source
collections explicitly, and Excel retains its existing sheet and column schema.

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
