# FMC backup deep extraction

## Reviewed deployment fields

Coverage names explicit fields for domain, identity, inline-set, discovery,
external CA and prefilter records. Empty values are reported as not configured
and null values as unavailable. These labels do not establish enforcement.
Safe descriptions, CA name components and valid prefilter tunnel-tag UUIDs
are retained where present. A tag UUID alone does not establish its target.
Populated inline sets, discovery NetFlow and realm proxy values remain unverified
until their native structures can be validated. Raw CRLs and proxy credentials
are not retained.

## UUID and extraction scope review

The reference resolver matches UUIDs by expected object kind and archived
revision, domain and, where applicable, device. A match identifies an archived
definition. It does not prove the policy was deployed or enforced. The preview
and workbook use scoped resolution for names. If an ID has conflicting
resolutions or an unresolved use, the shared display lookup retains the ID.
Policy parents also use an owner-scoped lookup. A self-reference remains
unverified. Domain parent candidates show a name only for a unique non-self ID.

The supplied archive was checked across 23 revisions using deployment records.
Counts are occurrences, including repeats across revisions. The revised check
found 73,548 resolved references, all with explicit target names. The initial
check found 73,627 because 79 policy references were counted twice. It found
no conflicting displayed names in that archive. The check found 224
destination-zone, 174 source-zone, 124 URL-category and
four URL-list references on unassigned rules with no corresponding definition
in the selected revision. Another 112 interface references were outside the
resolver scope. These are not repaired using another revision or a name guess.
The unassigned rules still have no verified policy or position.

Run the updated check with
`python -m scripts.diagnostics.inspect_fmc_reference_resolution <backup.tar>`.
This check covers deployment records only. It does not load LINA, VMS or
manager evidence. Use the full analysis for those separate source planes.
The output contains counts and resolver field names only.

### Scope compared with FortiGate reporting

FortiGate's reference index provides a useful reporting scope. FMC has its own
object kinds and policy semantics. The comparison below identifies equivalent
reporting needs without assuming feature equivalence.

- **Addresses and services** — retain network and service definitions, nested
  group members, literals and UUIDs. FQDN crosswalks and incomplete or cyclic
  groups remain explicit evidence. Continue investigating missing definitions
  and mixed selectors before treating a group as fully expanded.
- **Interfaces and zones** — retain device, domain, VLAN and zone links. The
  112 out-of-scope interface references need device or scope evidence. Do not
  attach an interface based on its name.
- **Access and inspection policies** — retain rule order, defaults, selectors,
  logging, IPS, variable-set and file-policy references. Policy parent UUIDs
  now resolve by kind and scope. The Snort parent tokens in this archive do
  not match same-kind policy names or UUIDs in the revision. Their meaning remains
  unverified. See the [Cisco access-policy guide](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/device-config/760/management-center-device-config-76/access-policies.html)
  for the product concept of inheritance.
- **URL, DNS and identity** — retain URL lists, categories, DNS rules and
  realm settings. Unassigned URL categories and lists lack corresponding
  definitions. Native list bodies, dynamic category behavior and effective
  identity mappings require separate evidence.
- **NAT, routing and VPN** — retain explicit LINA and snapshot settings with
  their source and ordering evidence. Numeric snapshot IDs are not deployment
  UUIDs. Unclassified NAT, incomplete bindings and missing device ownership
  remain unverified.
- **System and management** — retain explicit device, HA, discovery, logging
  and certificate metadata. Manager associations remain candidates. Keys,
  credentials, certificate bodies and checksum values are excluded. Native
  alert `inuse` is retained as an uninterpreted code.

Field accounting reports projection coverage, not full feature support.
Prioritize new formats when a source field has a safe, identifiable structure
and a reporting use. Unknown native tokens, omitted secrets and unverified
relationships must remain visible as limitations.

### Interface, intrusion and certificate metadata

Interface attributes retain the explicit domain UUID, bounded domain literal and
native modification time. Intrusion layers retain the owner UUID and report
same-revision ID candidates, including ambiguous and unobserved matches. A match
does not establish effective ownership. List checksums and CA fingerprint fields
are represented by presence flags only. The checksum and fingerprint values are
excluded. The native certificate version form `3 (0x2)` is retained without
interpreting it as a software version.

The `raw_data.URLListObjectData` reader also accepts bounded line-oriented
payloads. It skips comment lines and retains validated URL or host literals as
separate archived evidence. Reference UUIDs are compared with list objects in
the same revision. Unmatched payloads remain unassigned. Matching behavior and
the meaning of the reference are unverified. Catalog and manager-only records
still require separate scope evidence before they can be assigned to a device.

Mixed `FirewallRule.sourceNetworks` and `destNetworks` selectors retain validated
object IDs, IP literals and geographic object IDs in `partial_network_selectors`
when the full selector cannot be mapped. Invalid or unrecognized entries are
counted. These operands remain separate from the rule's canonical match fields.
Network object references are resolved within the same archived scope. Geographic
objects and literal semantics remain unverified. Field coverage reports Partial.

The offline reader projects selected configuration from the deployment database, LINA evidence and the revision-bound VMS snapshot. These are separate source planes. The reader remains experimental and partial. An archive group is not a verified device identity. No live deployment or enforcement is established.

## Reproduce locally

Use a private archive path and an explicitly selected group and revision. Keep all generated diagnostics and workbooks outside the checkout.

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "<backup.tar>" --device <group> --revision <revision> --acceptance
python -m fwmigrate.application.source.fmc_backup_cli "<backup.tar>" --device <group> --revision <revision> --benchmark
python -m fwmigrate.application.source.fmc_backup_cli "<backup.tar>" --device <group> --revision <revision> --reference-bundle "<private-fmc-bundle.json>"
python -m fwmigrate.application.source.fmc_backup_cli "<backup.tar>" --device <group> --revision <revision> --layer-states-csv "<private-directory>/layer-states.csv"
python scripts/diagnostics/inspect_fmc_backup.py "<backup.tar>" --device <group> --revision <revision> --mode all --output "<private-directory>"
python scripts/diagnostics/inspect_fmc_manager_schema.py "<backup.tar>" > "<private-directory>/manager-schema.json"
python -m scripts.diagnostics.inspect_fmc_archive_coverage "<backup.tar>" > "<private-directory>/deployment-coverage.json"
```

The selected-revision inventory reports field shapes, counts and masked unknown keys. The manager command scans outer dump members only on request. It reads bounded gzip data and recognizes a fixed set of table and column names. Insert counts are statement candidates, not row counts. It never executes SQL. Unclassified, duplicate, oversized and unrecognized inputs remain visible as such. The manager plane is not imported into a selected revision.

## Mapping crosswalk

| Source and shape | Projection | Evidence and limits |
| --- | --- | --- |
| Deployment `NetworkObject.ip` | Network address or group | Literal values are mapped where supported. A typed literal does not prove deployment applicability. Multi-value and unresolved operands remain partial. |
| Deployment `FirewallRule.safe_search`, `safe_search_action` | Native rule settings | Explicit values only. Header injection fields are recorded as presence only. Effective semantics remain unverified. |
| Deployment `FirewallPolicy.advanced`, `htmlResponses`, `geoBlocking` | Native policy settings and existing policy references | Allowlisted scalars and UUIDs only. HTML bodies are excluded. Geo literal counts do not establish effective blocking. |
| Deployment `FirewallPolicy.securityIntelligence.pseudoRules` | Security Intelligence policy evidence | Retains bounded IDs, types and source positions. Does not infer policy enforcement. |
| VMS `UnifiedNGFWRule`, `UnifiedNGFWDefaultAction` | Archived ACL evidence and Native Sources | Native enable flag, order ID, action code, logging flags, profile code and typed numeric bindings. Compact application selectors retain their type and ID codes. Unknown formats and negative codes stay unverified. No action meaning or effective order is inferred. Rules are not added to deployed ACP rows. |
| VMS `ManualNat64Rule` | Unclassified manual NAT evidence | The discriminator does not establish IPv6-to-IPv4 translation. Numeric references resolve only against the same snapshot and expected object type. Empty values remain empty. No effective order or enabled state is inferred. |
| VMS `PixStaticRouteTable` | Routes and native bindings | Strict numeric network lists, explicit metric and tunnel flags. Host gateway requires a single host literal. Ambiguous references remain unresolved. |
| VMS `PixF1InterfaceTable` | Archived interface evidence | Explicit address, mask, VLAN, MTU, interface flags and zone references. Duplicate map keys are excluded. No device assignment is inferred. |
| VMS `SecurityIntelligencePolicy.si-rules` | Security Intelligence native evidence | Preserves bounded native IDs and action tokens. Numeric IDs are not deployment UUIDs. |
| VMS reusable `Network`, `PortObject`, `Service`, `PortList`, `SecurityZone`, `URLObject` | Archived Objects and the archived object preview | Preserves supported literals, direct group links and zone interface UUIDs. Duplicate IDs remain ambiguous. Interface UUIDs have no verified device assignment. |
| VMS network, service and AAA groups | Archived Objects and native selector details | An iterative graph identifies cycles, ancestors of cycles and incomplete descendants. Resolution describes observed links only. No source records are rewritten or expanded. Duplicate IDs remain ambiguous. |
| VMS service element `protocol` | Archived service protocol | Numeric values 1, 6, 17 and 58 use the [IANA protocol registry](https://www.iana.org/assignments/protocol-numbers). The native number remains available. Other numbers remain numeric. ICMP type and code are retained only in the observed numeric or explicit `any` forms. |
| VMS `DNSServerGroupObject`, `InterfaceRole`, `AAAGroupServer`, `AAAServer`, `IdentityRealm` | Archived Objects | DNS JSON is decoded through a field allowlist. AAA group links and interface patterns are retained. Realm credentials and local user content are excluded. |
| VMS identity, intrusion, variable and reference objects | Archived Objects and policy bindings | UUIDs and reference types are retained where explicitly present. Numeric snapshot IDs remain separate from deployment UUIDs. |
| VMS identity, prefilter and network-analysis settings and prefilter rules | Inspection settings | Preserves native references, selectors and flags. Effective action and assignment semantics remain unverified. |
| VMS DNS, time synchronization, logging, SNMP and HA settings | Archived platform evidence | Explicit allowlisted scalar values, interface references and selected table fields. Unrecognized values and free-form tables remain unverified. Secret-bearing HA and SNMP fields are excluded. |
| VMS `PoolObjectIPv4` | Address pool | Validated explicit IPv4 range and mask. Invalid ranges remain unverified. |
| Manager SQL dumps | Opt-in schema inventory and existing association candidates | Manager timestamps and scope do not establish selected-revision state. Opaque payloads are never deserialized. |
| Selected LINA BGP and OSPF clauses | Archived system settings | Explicit process and address-family context accompanies allowlisted neighbor, redistribution, filtering and process settings. Secret-bearing, unknown and scope-control clauses are counted separately. No routing state is inferred. |

The VMS snapshot XML is bounded and rejects declarations and external entities. Native IDs are scoped to the selected snapshot. Duplicate typed IDs remain ambiguous. The existing deployment resolver is not used to match VMS objects by name.

## Reference review

The following projects describe API resources or exports. None was verified to decode this native TAR layout. No code or runtime dependency was imported. Repository licenses are listed as observed during review.

| Reference | Code or documentation inspected | License and use |
| --- | --- | --- |
| [Terraform FMC provider](https://github.com/CiscoDevNet/terraform-provider-fmc) | [Access rules](https://github.com/CiscoDevNet/terraform-provider-fmc/blob/main/docs/resources/access_rules.md), [policy settings](https://github.com/CiscoDevNet/terraform-provider-fmc/blob/main/docs/resources/access_control_policy.md) | MPL-2.0. REST resource schemas and validation examples. |
| [FMCAnsible](https://github.com/CiscoDevNet/FMCAnsible) | [Configuration module](https://github.com/CiscoDevNet/FMCAnsible/blob/main/plugins/modules/fmc_configuration.py), [network rule example](https://github.com/CiscoDevNet/FMCAnsible/tree/main/samples/fmc_configuration) | GPL-3.0. Version-specific API operations and examples. |
| [fireREST](https://github.com/kaisero/fireREST) | `fireREST/` and its README | GPL-3.0. REST client hierarchy and references. |
| [csvExportFirepower](https://github.com/raghukul-cisco/csvExportFirepower) | [fmc_get_config.py](https://github.com/raghukul-cisco/csvExportFirepower/blob/main/fmc_get_config.py) | MIT. REST-to-CSV reporting. |
| [Cisco FMC MCP server](https://github.com/CiscoDevNet/CiscoFMC-MCP-server-community) | [Server entry point](https://github.com/CiscoDevNet/CiscoFMC-MCP-server-community/blob/main/fmc_mcp_server.py), `sfw_mcp_fmc/` | MIT. REST query wrapper. |

Use [Cisco's access control REST guide](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/API/REST_API_config_guide/secure-firewall-management-center-rest-api-for-access-control-policy.html) for API semantics. REST field names alone cannot establish the meaning of internal VMS codes. Cisco ASA/FTD command references and the existing CLI parser provide the separate LINA syntax basis.

The routing allowlist also uses Cisco's [ASA 9.16 BGP guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/configuration/general/asa-916-general-config/route-bgp.html), [ASA 9.23 OSPF guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa923/configuration/general/asa-923-general-config/route-ospf.html), and [ASA neighbor command reference](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/I-R/asa-command-ref-I-R/n-commands.html). These describe CLI syntax. They do not verify the device or deployed state of a selected archive member.

## Measured comparison

The same local archive and revision 368 were used before and after, starting at commit `293f07a`. Results describe one archive only. Each timing is one run and does not establish a speedup.

| Metric | Baseline | Enhanced |
| --- | ---: | ---: |
| Archive groups / revisions | 19 / 23 | 19 / 23 |
| Deployment object and policy rows discovered / mapped | 8,040 / 8,040 | 8,040 / 8,040 |
| Deployment resource types in accounting | 30 | 30 |
| Address / group preview rows | 7,759 / 33 | 7,759 / 33 |
| Service / service group preview rows | 85 / 67 | 85 / 67 |
| Deployed ACP rules | 59 | 59 |
| NAT / route preview rows | 28 / 17 | 56 / 34 |
| Additional VMS access rules / default actions | 0 / 0 | 77 / 1 |
| Additional VMS interface / SI policy records | 0 / 0 | 6 / 1 |
| Native policy settings / rules with settings | 0 / 0 | 1 / 59 |
| SI pseudo-rule entries | 0 | 16 |
| Reference results resolved / out of scope | 16,460 / 12 | 16,460 / 12 |
| Validation info / warning | 12 / 18 | 12 / 20 |
| Structural checks passed | 48 | 52 |
| Acceptance total / analysis seconds | 28.560 / 8.230 | 20.369 / 5.570 |
| Acceptance peak working set, MiB | 209.5 | 209.0 |
| Selected temporary bytes in acceptance | 6,829,733 | 6,829,733 |
| Workbook bytes | 4,611,312 | 4,648,544 |

The comparison above predates the reusable-object and platform evidence additions. The deployment row count excludes auxiliary data. New VMS records are a separate evidence plane. The extra NAT and route rows must not be added to deployed counts as unique configured rules. The VMS route projection expands two native tables into 17 rows. The original 28 NAT preview rows and 17 route rows were already present before this change.

The latest revision 368 acceptance run passed 54 structural checks. It produced 15,718 archived object and link rows, 54 platform rows, 375 ACL evidence rows and 10 interface evidence rows. The graph found 21 groups with resolved observed links and no cycle edges. The run took 26.057 seconds and peaked at 253.7 MiB. The workbook was 5,933,688 bytes. These measurements include workbook readback and do not establish semantic parity or a performance improvement. Two other large snapshot selections also passed structural checks. Their group graphs contained 38 and 24 resolved observed groups respectively.

The 8,040 deployment rows comprise 30 accounted resource types. The mapper accounts for all rows, including partial and native-only projections. This is not a count of fully interpreted records. The archived object rows include links and can overlap the deployed source. The latest findings contain 12 informational out-of-scope references and 22 warnings. The warnings comprise 17 unsupported-native-resource, two partial-native-resource, two unsupported and one unverified-vms-nat-order findings.

The primary selection produced a private workbook and three CSV reports after the final changes. Acceptance also checked deferred preview, CSV serialization and workbook readback. The selected deployment and LINA reference planes accounted for 8,442 and 8,014 resolved references respectively. The VMS plane accounted for four. These are reference occurrences.

Field outcomes count occurrences, not unique records. `NetworkObject.ip` changed from 7,745 partial and 16 unverified to 7,744 extracted, one partial and 16 unsupported. This corrects accounting of existing output. It does not add 7,744 objects. `FirewallRule.other` is now classified by recognized nested fields instead of one aggregate. Explicit empty fields have their own outcome. The 12 out-of-scope references remain visible.

The benchmark separately sampled selected-revision processing. Baseline and earlier enhanced runs used 3,903,488 temporary bytes with an artifact cache hit. Profile, analysis and preview times were 4.795 / 3.124 / 0.252 seconds before and 3.850 / 3.008 / 0.246 seconds after. These samples predate the final VMS access evidence addition and are not a performance guarantee.

The earlier allowlist-only manager scan accounted for 32 schema candidates.
The current discovery scan accounts for 340 dump members. The selected deployment inventory contained 8,030 object rows and 10 policy rows. The diagnostic inventory includes additional auxiliary rows with a different denominator.

## Verification and remaining gaps

The acceptance run checks deferred preview, CSV serialization and workbook readback. The workbook includes the separate native evidence. Focused synthetic tests cover malformed selectors, duplicate IDs, secret suppression, snapshot scope, route bindings and IPv4 pool validation. The test suite does not establish live behavior.

The local review also generated a partial workbook and coverage, unresolved-reference and configuration-finding CSVs in a private temporary directory. These reports contain configuration data and must remain outside the repository.

The focused Cisco FTD, collection and backup route suites passed 185 tests. Frontend tests, lint and build passed. Full local CI passed 136 native parity tests and runtime verification. Its latest backend regression reported 2,495 passed and 25 failed. A clean copy of the base revision reproduced 21 failures. The four catalog tests passed in isolation on both versions. Full-repository Ruff also reported an existing error in FortiGate-to-PAN-OS VPN planning. The full CI result remains failed.

The 23 selected CLI candidates included BGP and OSPF process statements in other revisions. One routing-bearing selection passed all 54 structural checks. Its routing accounting recorded 33 recognized child statements, four unrecognized statements and one scope-control statement. Revision 368 had no routing child statements in its selected CLI. Candidate selection does not establish device assignment.

- Native action codes, full application and URL selectors, deployment order and assignment require same-revision authoritative evidence. Preserve them as unverified.
- Manager SQL and opaque object stores cannot establish revision state without a reliable crosswalk. No SQL is executed and no object deserialization is attempted.
- Unknown native types, unsupported NAT modifiers, dynamic routing, complete VPN and inspection semantics remain partial.
- No same-revision REST or device ground truth was available. Cross-version equivalence and parity with FortiGate or PAN-OS are unverified. Migration and completeness-dependent audit features remain disabled for backup input.

## URL and native mapping refinement

Archived URL literals retain their original spelling, including a leading wildcard. Unsupported forms remain unverified. The scoped URL graph records observed links, missing or ambiguous members, and cycles. Matching behavior has not been verified on a device. The graph is included in the URL preview and workbook.

VMS VPN settings are projected into existing typed models when their archived parent is unique. Native settings and source identity remain available alongside the projection. File malware and SSL settings retain validated native values without implying a complete inspection policy. VPN evidence is listed by source plane. Cross-plane records are not merged without a verified identity.

The latest revision 368 run passed 57 structural checks. It preserved five wildcard URL objects and two inline wildcard literals. All 17 URL objects were leaves, so nested groups and cycles were validated with synthetic tests. The workbook contains two S2S IKE settings and two S2S IPsec settings.

Compared with the previous export, the 59 access control rule identities and all workbook rule fields except one URL field were unchanged. The 12 unresolved reference rows were unchanged. Coverage now marks 16 empty network-group IP lists and two empty file lists as not configured. One URL field moved from unsupported to partial. Findings distinguish empty, unavailable and metadata-only evidence from partial mappings.

The acceptance run took 27.316 seconds and reached 251.4 MiB peak working set. The preceding run took 26.057 seconds and reached 253.7 MiB. Single runs do not establish a performance change. Full local CI still failed on repository-wide Ruff and 25 backend tests. Native parity and frontend checks passed. The focused Cisco FTD and collection suites passed 183 tests.

## Discovery and reconciliation refinement

The opt-in `inspect_fmc_backup.py` diagnostic inventories outer and device TAR members by class. Use `--deep-containers` to inspect one additional level of container metadata. It examines at most eight candidates with an 8 MiB size limit per candidate. Oversized and unreadable containers remain unverified. No nested files are extracted to their supplied paths.

The manager schema diagnostic accepts `--discover` to inspect bounded CREATE headers outside the prior allowlist. It returns structural identifiers and types without SQL defaults or row values. Keep diagnostic output local. Manager schemas are not proof of selected-revision configuration.

The current archive contains 340 manager dump members. The bounded header scan found
298 table schema candidates and 42 virtual views. The two larger compressed
members now use a bounded prefix read. View queries are never executed or
retained. The revision 368 deployment and policy databases contained 47 and
19 tables respectively. Unclassified payloads remain unparsed.

Access control reports retain deployment selector presence and attach VMS bindings for unique numeric rule-ID candidates in the same revision. The 59 candidates do not establish effective rule semantics. Missing, null and empty selectors remain distinct from an unrestricted selector.

Platform evidence retains native scalar and table values alongside validated boolean and numeric projections. Unknown table fields and credential values remain excluded.

Route evidence compares normalized destinations across VMS and the selected LINA member. All 17 pairs had unique destination candidates. Gateway and interface comparisons remain separate and device scope is unverified. No source records are merged. The native `ManualNat64Rule` type is retained without assigning NAT64 translation semantics.

Revision 368 passed 60 structural checks, including selector and route evidence workbook readback. The final run took 26.347 seconds and peaked at 253.1 MiB. Single runs do not establish performance equivalence. The re-export retained all 59 rule identities and displayed rule fields, all 12 unresolved rows, and all 222 coverage entries. Findings counts were unchanged.

Repository-wide Ruff passed after a loop-variable rename in the FortiGate-to-PAN-OS VPN planner. The final full CI run reported 2,509 backend tests passed and 25 failed outside the FMC suites. Native parity and frontend checks passed. The focused Cisco FTD and collection suites passed 189 tests. A second routing-bearing revision passed 60 structural checks.

Full semantic reconstruction, cross-source device identity, NAT ordering and additional routing families remain unverified.

## Phases S–V

The offline reader continues to keep deployment, VMS, LINA and manager evidence separate. No manager rows are imported into a revision. No assignment, effective order or live state is established by these changes.

### Schema and ownership

Use `inspect_fmc_manager_schema.py <archive> --disposition` for the opt-in schema matrix. It covers all dump members, including unreadable and limited headers. Signatures hash the ordered column names and types. The matrix exposes only allowlisted column names and table names. Unknown names use fingerprints. Relationship columns are hypotheses. Row cardinality and null shapes remain uninspected unless a dedicated reader supports the table.

The current local archive yielded 340 members, 298 table candidates and 254 distinct
table signatures. Triage classified 57 configuration candidates, 12 relationships,
47 operational/cache members, 103 internal/catalog members, 6 sensitive members,
73 unclassified readable members and 42 virtual views. These classifications
guide review and do not establish row semantics. Existing sensor and relationship
readers remain manager-scoped.

The bounded manager settings reader projects realm session timeouts, native
network discovery settings and classification metadata from `realm_info`,
`netmap_info` and `classification_new`. Preview source metadata and the
Native Sources sheet identify these as manager evidence. The local archive
contained 8, 1 and 38 parsed rows respectively. Binary realm domain identifiers
remain unverified and are counted as unprojected fields. No manager row is
assigned to a selected device or revision. Numeric codes retain their native
field names and receive no inferred meanings.

Manager SQL realms and deployment realms remain separate even when names or
numeric IDs match. SQL user identities reference only SQL realms in the manager
scope. Duplicate SQL IDs remain ambiguous. The bounded realm candidate
crosswalk records name and native-ID coincidences in preview metadata and
Native Sources without applying manager values to deployment records.

The ownership crosswalk groups explicit policy, interface, HA and manager UUID evidence. It retains interface and domain identifiers where present. A manager match or HA role does not establish revision applicability. Conflicting device candidates remain conflicting. See `Archived Device Ownership` in CLI Source Evidence and the preview source metadata.

### ACP encodings

An archive-wide check found 849 firewall-rule occurrences with empty
`orig_client_networks` lists. Coverage now records these as not configured.
Explicitly empty network selectors receive the same distinction. Missing and
null values remain unavailable. These labels describe the archived fields.
The same check found 803 empty application lists and 46 populated lists.
The empty lists are reported as not configured. A repeat scan classified all
46 populated lists as partial, including four filter-only lists.

Original-client selectors remain separate from source networks. When present,
the reader retains UUID-shaped object references and validated IP literals as
partial native evidence. Geographic literal encodings remain unverified.
The [Cisco access rules guide](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/device-config/770/management-center-device-config-77/access-rules.html)
describes original-client and proxy-source constraints separately.

Use `inspect_fmc_selector_encodings.py <archive> --device <group> --revision <revision>` for occurrence and unique-encoding counts. The diagnostic omits source values. It scans all VMS rule records, including records without a deployment rule-ID candidate. Filter the Access Control Rule Evidence sheet by `ID_CANDIDATE` when reviewing the 59 deployment candidates.

The selected revision had 57 unverified occurrences on those candidates before this change. Other VMS rules contribute additional occurrences and must be counted separately. Strict IP host/prefix and TCP/UDP protocol/port shapes are now decoded when the corresponding native object representation is observed in the same snapshot. Direct referenced deployment values are compared within the same revision and compatible domain. A value match remains a candidate. No rule is merged or changed based on an ID alone. Unknown codes, opaque URL values and unsupported shapes retain their status. Empty selectors never become `Any`.

### NAT and routing

NAT findings now use neutral terminology. The native discriminator remains source metadata. NAT evidence compares four explicit normalized operands only when both planes supply them. Missing operands remain unverified. Duplicate operand keys remain ambiguous. Interface, service, translation mode, device scope and order require independent evidence before equivalence can be established. No canonical deduplication is performed.

Route evidence continues to compare destination candidates and separate gateway/interface values. The second routing selection exercises LINA routing statements. Dynamic routing support remains limited to recognized statements and their explicit process context.

### Platform, VPN and inspection

| Native field | Projection | Verification boundary |
| --- | --- | --- |
| Platform scalar and table fields | Existing typed boolean, integer and allowlisted table projections | No new effective device assignment. Null and unsupported shapes remain unknown. |
| `Ike2` priority, lifetime, DH groups and algorithm lists | IKE policy fields | Explicit numeric values and recognizable algorithm names only. Numeric algorithm codes remain native evidence. |
| `IPSecProposalBase.pfs`, `rri`, lifetime fields | S2S IPsec settings | Requires a unique archived topology parent. No live tunnel state. |
| `IPSecSettings` keepalive, lifetime and split-tunnel flags | Remote-access IPsec settings | Strict integer and boolean parsing. Unrecognized values remain in native evidence. |
| `FilesMalwareSettings`, `SSLPolicySettings` | Archived inspection settings and policy-group evidence | Numeric fields are retained without inventing enum meanings. Missing or opaque SSL references remain unverified. |

The [Cisco IKE guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa912/asdm712/vpn/asdm-712-vpn-config/vpn-asdm-ike.html) describes IKE policy fields and lifetime units. It does not establish proprietary VMS encoding. Existing VMS schema names and values provide the extraction evidence.

Collection Evidence now lists the selected archived inputs and their partial status. It never claims live collection completeness. Full Excel includes the corresponding native and VPN evidence. Structural acceptance checks the ownership, NAT and typed VPN projections against workbook readback.

### Field-level boundaries

- `Ike2.priority`, `lifetime`, `dh-grp-list` and named algorithm lists project to IKE policy fields. Numeric algorithm codes remain native evidence. The VPN Source Evidence sheet exposes the projection.
- `IPSecProposalBase.pfs`, `rri` and lifetime fields project to S2S IPsec settings only with a unique archived topology parent. `IPSecSettings` flags and lifetime values project to remote-access IPsec settings under the same constraint.
- Logging, HA, DNS, SNMP and time settings retain allowlisted scalar and table values in native evidence. Unknown table columns and credential values are excluded. Scalar and table counts can overlap with other evidence and do not represent deployed settings.
- `FilesMalwareSettings` capture, sandbox and timeout numbers and the file-type code remain in archived inspection settings. `SSLPolicySettings.ssl-policy` remains a native identifier when present. Policy-group links are reported as candidates in Native Sources. Neither establishes effective policy assignment.
- NAT object-section rows retain their source-pair observation separately. Missing twice-NAT destination operands are never synthesized. The evidence accounting check covers both manual and object-section records.

### Identity and default-action field review

The archive-wide mapping review found 368 uniquely identified firewall-rule
records with no policy ordering reference in the same revision. These now
produce separate unassigned native rule evidence. The archived ACL evidence
view exposes their explicit selectors, actions and flags. References resolve
only within the existing source scope. No policy, order or device assignment is
inferred. Duplicate rule identities remain rejected. The review found source
network selectors on 296 of these occurrences.

The final archive-wide mapping pass covered all 23 deployment packages and
reported no rejected or unsupported records in the mapped record accounting.
This includes partial native projections. It does not establish full field
coverage. Two selections with unassigned rules passed structural acceptance.
Workbook readback reconstructs oversized URL data from Text Overflow.

The local review compared nested deployment shapes in revisions 368 and 260.
An additional bounded pass inspected all 23 deployment packages. It found
26 `IntrusionLayer` and 26 `IntrusionPDL` occurrences previously grouped
under Other. These counts include repeated archived records. Both types now
appear as separate partial native resources with numeric flags, safe
description, dependency UUID candidates and nested field counts. Rule
configuration and custom variable contents remain unparsed.
The native resources are not merged with deployed intrusion policies.

List and URL field coverage distinguishes validated entries, explicitly empty
lists and unverified values. SHA list contents remain excluded. Native count
and type codes are retained when explicitly numeric.

The layer reader now projects allowlisted numeric, boolean-shaped and
path-specific enum values from 31 advanced sections, including DNS, HTTP inspection, SSL,
TCP/UDP streams, normalization and protocol preprocessors. It retains native
state codes and UUID-shaped source identifiers. It records counts of
unrecognized sections and unprojected fields at supported paths. The local
pass observed 9,360 projected setting occurrences across the 52 records.
These are archived occurrences, not unique settings or effective policy values.
Other values, nested rule configuration and layer inheritance remain unverified.
The reader also retains validated `ipvar` and `portvar` expressions separately
for each native variable scope. The bounded pass projected 468 of 494 entries
in each of the global, PDL and Sourcefire scopes. The remaining entries were
custom variables. Expressions and references are preserved without expansion.
The archive's 26 layer payloads exceeded the ordinary 2 MiB JSON limit.
Intrusion layers have an 8 MiB per-record limit, with the existing aggregate
mapping budget retained. The bounded mapping pass projected all 26 layers and
26 PDL records. Other resource types retain the ordinary limit.
The final archive-wide pass inspected all 46 deployment tables without
unclassified type labels. This establishes type accounting only. Partial
resources and unsupported field shapes remain.
Cisco's [7.1 layer guide](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/device-config/710/management-center-device-config-71/intrusion-layers.html)
describes inheritance and overrides. It does not establish the meaning of the
archive's native state codes.

Identity policies now retain explicit captive-rule flags, redirect port,
maximum login attempts, UUID-shaped certificate and mapping-filter identifiers,
category permission tokens and geographic object/count evidence. Page content
and non-UUID directory filter values are excluded. Presence flags do not
establish active authentication or certificate trust.

Access-control default actions retain the same allowlisted safe-search and
header-presence metadata as ordinary rules. Explicitly empty archived
security-group and dynamic-object selectors are accounted for as not configured
in that source. They do not establish an unrestricted match. Policy description
and logging coverage distinguish the existing projections from unknown fields.

These mappings remain revision-scoped and partial. Non-UUID certificate labels,
unrecognized values, live assignment and effective policy behavior remain
unverified.

### URL and list metadata encodings

Across the 23 archived packages, 3,016 URL object occurrences contained 2,984
recognized URL literals, six empty lists and 26 bare host patterns with a
leading dot or underscore. These patterns are retained separately with their
source positions in URL Objects preview and Native Sources Excel evidence.
Their matching behavior remains unverified. A group referring to such a leaf
remains partial. The [Cisco 7.1 object guide](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/device-config/710/management-center-device-config-71/objects-object-mgmt.html)
describes URL matching generally and does not establish the behavior of these
archived patterns.

List metadata retains numeric-text list types and boolean-shaped priority and
system-object values without interpreting their native codes. List checksums
remain excluded. Geolocation master lists retain bounded two-letter literal
tokens and UUID-shaped object references, with unrecognized entry counts.
All 33 observed master lists had empty literal and object arrays. Empty lists
describe the archive only and do not establish live geolocation enforcement.

### Intrusion rule-state crosswalk

The reader retains native state-code counts for layers and individual PDL
rule UUIDs, state codes, source UUIDs, layer-status and noalert codes. The
Intrusion Rule States worksheet contains the bounded per-rule projection.
The preview shows counts and reference evidence. Layer candidates are matched
using the PDL's explicit state-source reference and rule UUID within the
selected revision. A UUID-only match remains labeled as such.

Across the 23 packages, 1,245,558 layer entries and 123,244 PDL entries had
valid UUID/state shapes. All PDL state sources matched their own layer-info
references and one layer rule candidate. Of those, 122,932 codes matched and
312 differed. Counts include repeated archived occurrences. Code equality
does not establish effective rule behavior or live deployment.

The optional layer-state CSV streams valid observed layer rule entries for
one revision, including entries not referenced by a PDL. It records UUIDs and
native codes only. The command requires a new file, removes incomplete output
on processing failure, and reports skipped records and invalid optional fields.
The existing archive and JSON size limits still apply. A local test of one
revision exported 95,712 rows and verified the CSV row count. The CSV contains
configuration identifiers and should remain in a private directory.

The [Cisco access-control API guide](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/API/REST_API_config_guide/secure-firewall-management-center-rest-api-for-access-control-policy.html)
distinguishes policy assignment and deployment. It does not define these
internal intrusion-state codes.

### Archived device-policy candidates

The device ownership evidence also lists revision-local DEVICE_POLICY_MAP
rows joined to observed policy definitions. UUID byte order is reported as a
candidate encoding. Unknown and duplicate policy identities remain explicit.
The map can identify an archived association candidate even when the separate
NGFWPolicy record has no access-policy reference. The source evidence does
not verify that the policy was deployed or active on the device.

### Optional REST bundle comparison

The local reference mode accepts the existing `cisco-fmc-rest-export-v1`
format (up to 64 MiB). Use an authorized, sanitized export with the same policy
and rule UUIDs and the intended snapshot. The command makes no network calls
and prints counts only. It compares explicit action, enabled and six selector
projections for unique policy/rule ID candidates. Missing, unsupported and
ambiguous values remain uncomparable. Known domain mismatches are excluded.

The result always reports comparison-only status. Snapshot alignment, device
assignment, inheritance and enforcement require independent evidence. Matching
projections do not establish semantic equivalence. The comparison cannot
validate internal intrusion-state codes.

### Local validation results

The two selected revisions passed structural acceptance with workbook readback. The primary selection retained 59 access rules and 12 out-of-scope references. The routing selection retained 21 access rules and seven out-of-scope references. The 10 decoded destination literals had no direct deployment value match. A recognized encoding alone does not establish rule equivalence.

The primary selection contains 28 VMS NAT records and 28 LINA NAT records. Manual and object-section evidence remain separate. All 17 VMS and 17 LINA static routes had unique destination candidates, with scope and full equivalence unverified. No canonical records were merged. The routing selection had no static NAT or route evidence; recognized dynamic routing statements remain partial.

The private acceptance exports and diagnostic matrices contain the detailed counts and field outcomes. Run the diagnostics locally and keep their outputs outside the checkout. Full regression results and timing depend on the local environment. Structural checks do not establish live-device parity.

## Typed settings projections

### LINA crypto definitions

The selected CLI reader projects explicit IKEv2 policy priorities, lifetimes,
DH groups, encryption, integrity and PRF values, plus IPsec proposal ESP
algorithms. Each definition retains its source line and recognized clauses.
Conflicting clauses remain in evidence and are omitted from the typed field.
Unknown clauses and certificate or key material are never copied. The
definitions appear in the VPN preview and VPN Source Evidence workbook sheet.
Crypto-map proposal references retain ordered, same-member candidate matches
in Archived VPN Statement evidence. Duplicate names remain ambiguous.

Two of the 23 selected CLI candidates contained these definitions. Their
presence does not establish a tunnel binding or active negotiation. The
[Cisco ASA VPN CLI guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-site2site.html)
describes the supported command structure.

### FMC settings

Protocol Inspection also retains explicit DNS message limits and TCP-inspection
flags, IP-options actions, TCP-map ranges and urgent-flag actions. Connection
advanced-options references are matched to TCP-map names within the selected
member. The preview and workbook show parameter values and source lines.
Unknown clauses remain unverified. Archived settings do not establish
enforcement. The [Cisco ASA inspection guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/inspect-basic.html)
and [connection settings guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/conns-connlimits.html)
describe the command structure.

FMC Settings uses grouped configuration rows from `system_reporting.py`. Each row carries a category, value, optional qualifier and unit, source plane, status and source references. Identical observations within a source plane share a row with all references retained. Conflicting values and observations from different planes remain separate. Archive ownership and active state remain unverified.

LINA timeout pairs retain supported qualifiers. Logging message IDs, destination interfaces, SNMP versions and ports, and explicit DNS groups are projected without credentials. Native platform table records keep their allowlisted fields together. Missing values and unrecognized table fields do not establish disabled settings. Raw native identifiers remain available through source references and diagnostics.

Protocol inspection, interface MTU and routing statements have separate projections and workbook sheets. Protocol inspection preserves line-based hierarchy and binding evidence. A service-policy statement does not establish enforcement or an intrusion policy. MTU and routing records do not establish a verified device assignment.

Preview, CSV and the configuration sheets use the same projection functions. Full workbook evidence remains available in the existing evidence sheets. The Settings print stylesheet hides navigation, search and collapsed evidence, and repeats table headers. Print pagination depends on the browser and paper settings.

The parser reads bounded archive evidence without executing archive SQL or deserializing EOStore payloads. It does not infer relationships from matching names, establish live state, or resolve ambiguous device ownership. Unsupported syntax and native fields remain subject to the existing coverage limits.

### Settings reader

The System & Logs Settings reader uses the existing tab bar and shared DataTable component and styles for scalar settings, timeouts and structured records. Its Settings, High Availability, Logging, SNMP and Session Timeouts tabs select the corresponding archived observations. The presentation metadata in `settings_presentation.py` supplies labels and structured entity fields alongside the existing projection. It does not change archive extraction.

Failover links group compatible fields within an explicit source context and plane. Conflicting observations remain separate. This grouping does not establish device ownership or live HA state. SNMP management-station evidence stays separate from LINA host observations. Access-control logging resolves destinations only as scoped candidates.

Scalar source details and table row details retain provenance. The original logging evidence remains under Diagnostics & Coverage. Table CSV downloads contain the selected filtered rows and structured columns. Browser printing produces a non-interactive view of every available Settings tab, including the archive identity and uncertainty caveat. Full Excel retains the existing evidence sheets.

### Prefilter default rules and device policy settings

Prefilter policy details retain the archived default action, rule ID,
bidirectionality, mirror flag, logging and supported selectors. Selector states
distinguish absent, null and empty values. Unsupported selectors remain marked
unverified. These fields are available in the Inspection Policies worksheet.
The [Cisco 7.1 prefilter guide](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/device-config/710/management-center-device-config-71/access-prefilter.html)
describes default tunnel handling and logging.

Device policy settings also retain explicit switch, packet-transfer, passive
zone, application bypass and SAL settings where present. Interface UUIDs
remain source references. The field accounting marks compound SAL and
interface data as partial. Archived values do not establish deployment state.

Across the 23 revisions, `defaultSwitch` and `unzonePassive` contain UUIDs.
The reader retains those values without resolving their target types.
`complianceMode` retains its native token, including the literal string
`None`. Interface literal flags and URL object type metadata are projected
separately. File-list and URL-reputation metadata now participate in field
accounting. No file hashes are exported.

Device-policy group and container identifiers, HA UUIDs and the native
modification timestamp are retained when their shapes are recognized.
Chassis URLs are excluded because they may contain credentials. These
identifiers do not establish device ownership or active HA state.

The device ownership crosswalk compares each explicit HA UUID with HA records
in the selected revision. It retains missing and duplicate matches and reports
membership only for a unique record. Across the supplied archive, two of ten
references matched a record containing the device. Eight had no matching
record in their revision.

### Archive-wide structural review

The supplied archive was analyzed across all 23 revisions. The deployment
tables contained 68,232 records. All were accounted for by the mapper, with
zero rejected or unsupported records. The full preview was built for each
revision and its prefilter default settings matched the model.

This count includes repeated records across revisions and partial projections.
It does not establish that every field was decoded. Field accounting and the
separate source evidence remain the authority for individual gaps. Full
workbook readback was checked for the two representative revisions described
above.

The archive coverage command produces counts by native type, field outcome,
application catalog result and auxiliary record type. It covers deployment
tables and supported `raw_data` projections. LINA, VMS and manager evidence
require their separate diagnostics.
Unknown types are counted outside the allowlist.

### Application catalog candidates

The archived `raw_data.ApplicationDetectors` records include a tab-delimited
five- or six-column layout. Its first column matches numeric application
selectors and its second contains a display name. The reader retains only
unique, safely printable names referenced by rules in the same revision.
It keeps the three numeric columns without assigning meanings to them.
Other layouts, ambiguous IDs and unavailable records remain unverified.

Application catalog definitions are revision-scoped candidates. They appear
in rule previews and Native Sources. The catalog summary records observed,
unreferenced and matched counts. Catalog membership does not establish that
an application was detected in traffic or that the rule was deployed.

Across the supplied archive, 192 numeric application references matched
unique catalog rows. These references resolved within their own revision.
The count includes repeated references across revisions.

### Auxiliary device metadata

The reader projects allowlisted `raw_data.device_info` fields for model,
software, addresses, native policy UUIDs and revisions, and numeric device
metadata. Native times and codes retain their original values without
interpretation. Plain-text device and domain names and numeric `netmap_num`
are retained separately. Unknown fields and invalid addresses are excluded.

The auxiliary identity crosswalk compares `uid` and
`sensor_hardware_uuid` with explicit deployment device UUIDs in the same
revision. An exact match is a candidate only. It does not establish live state
or merge manager and deployment records.

Across the supplied archive, 70 device-info records yielded 25 exact
`uid` candidates. The remaining 45 UID references and all 70 hardware UUID
references were not observed in the deployment device UUID set. Repeated
records across revisions are included in these counts.

The country catalog contained 254 entries per revision. The examined
geolocation, access-policy, identity-policy and original-client selector
lists contained no geographic entries. The catalog is inventory only and
does not establish configured geographic blocking.

### Network discovery advanced settings

The reader retains explicit discovery storage, general, entity limit,
vulnerability mapping and IOC state values from `advancedConfig`. It also
retains identity conflict values and counts identity sources and logging
entries. Native numeric codes remain uninterpreted. IOC rules, identity
source contents and event logging entries are counted only. The resulting
native resource remains partial.

The [Cisco 7.1 network discovery guide](https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/management-center/device-config/710/management-center-device-config-71/discovery-policies.html)
describes these settings. The guide does not establish the meaning of every
archived numeric code.

### Intrusion policy layer references

The reader retains the native PDL UUID, PDL reference revision and ordered
layer UUIDs. It compares each UUID with the expected resource type in the
selected revision. Conflicting known domains are excluded and duplicate
matches remain ambiguous. Matches are candidates and do not establish the
effective inherited policy or verify the referenced revision.

The supplied archive contained 26 intrusion policy records across revisions.
Each PDL UUID and PDL reference matched an archived PDL, and each layer
reference matched an archived layer by UUID. Counts include repeated records.

### Interface group labels

The interface reader retains a bounded native group token separately from
explicit interface-group UUID lists. A shared label does not establish
membership or device ownership.

### External CA certificate metadata

For a single bounded PEM certificate, the reader extracts public subject,
issuer, serial, validity, signature OID and basic CA constraint metadata.
Native issuer and subject fields remain separate from parsed certificate
metadata. Certificate bodies, public-key fields and modulus values are never
exported. Invalid or mixed PEM input remains unverified.

### HA policy references and domain hierarchy

HA records retain native size and bootstrap codes and bounded UUID pairs from
`policy_ref`. Each pair is compared with device and device-policy IDs in the
same revision. A match is a candidate only. Bootstrap codes do not establish
live HA state. Domain records retain qualified names and explicit parent UUIDs,
with parent candidate counts and self-reference detection.

Domain records are included in the Native Sources worksheet. HA reference
details remain available in Archived HA Evidence and Native Sources.

Across the supplied archive, 2 of 24 HA pairs matched an explicit device and
policy pair. The other 22 remained unverified. All 11 observed domain parent
UUIDs equaled their own domain UUID. These are recorded as self-references
without assuming a parent hierarchy.

### Prefilter and variable metadata

Prefilter policy descriptions and explicit rule direction and mirror flags
are retained. Variable sets retain the native deletion flag. Cloud category
newly-added flags are recorded for validation and do not change category
selection. Missing or unrecognized flag values remain unverified.

### Routing clause coverage

The selected CLI candidates account for 73 routing child statements and two
address-family exits. Additional forms cover OSPF NSF helper and LLS settings
and BGP VRF router-ID auto-assignment. Original spelling and process context
are retained. The count excludes secret-bearing commands and does not establish
routing state.

The [Cisco ASA 9.19 OSPF guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa919/configuration/general/asa-919-general-config/route-ospf.html)
and [ASA 9.20 BGP guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/general/asa-920-general-config/route-bgp.html)
provide command context. The VRF auto-assignment form is retained as observed
without inferring an assigned router ID.

### VPN group-policy attributes

The LINA reader retains explicit group-policy protocol, timeout, filter,
DNS, VLAN and selected WebVPN/AnyConnect attributes. It also retains
scoped tunnel-group address-pool, authentication-server and alias references.
The Archived VPN Evidence view preserves source lines and scope. Secret-bearing
commands and free-text banners remain excluded.

The [Cisco ASA 9.20 VPN group-policy guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-groups.html)
and [AnyConnect guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/vpn/asa-920-vpn-config/vpn-anyconnect.html)
provide command context. Inherited values and active sessions remain unverified.

### Typed LINA remote-access profiles and group policies

An explicit `tunnel-group … type remote-access` creates a source-only connection
profile. General attributes supply the named default policy, AAA group and address
pools. WebVPN aliases retain their enable or disable state. Conflicting type
declarations and site-to-site groups remain evidence only. Names are unresolved
references and no parent VPN policy or authentication method is inferred.

Group-policy projections use the same scoped, allowlisted clauses as the VPN
evidence view. IPv4 and IPv6 split policies, split DNS, the split ACL and the
VPN filter are kept distinct. Explicit null settings remain visible in the
source evidence. Same-name VMS and LINA policies remain separate records.
Truncated VPN evidence does not create connection profiles. The selected archive
contained six remote-access declarations and 14 group-policy records across 23 CLI
members. These counts include revision
copies. They do not establish deployed configuration or live state.

### Threat-detection settings

All 23 selected CLI members contained explicit basic-threat and access-list
statistics commands. These are retained as management settings. Negated forms
are recorded as negations without asserting effective defaults or runtime
statistics. Other syntax remains unsupported. See the
[Cisco ASA threat-detection guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa920/configuration/firewall/asa-920-firewall-config/conns-threat.html).

### SNMPv3 identities

The selected CLI members contained ten SNMPv3 group and ten user statements.
Management settings retain group security level, user/group names and explicit
authentication and privacy protocols. Passwords, localized digests and engine
IDs are never retained. The encrypted marker is recorded only when present.
Unknown forms remain unsupported. See the
[Cisco ASA SNMP guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/configuration/general/asa-916-general-config/monitor-snmp.html).

### FQDN marker crosswalk

The archive-wide crosswalk found 36,337 native network objects with a numeric
FQDN marker. Across the 23 revisions, 27,441 matched a unique selected LINA
object by marker, name and DNS literal. Another 24 matched an explicit numeric
operand in a LINA FQDN command. These remain IP literals in native records.
The remaining 8,872 had no selected CLI marker counterpart. Counts include
revision copies and do not establish device ownership or DNS resolution.

Address preview and Excel show the CLI candidate family, source member and
line alongside the existing evidence status. Conflicting names, scopes or
duplicate IDs do not produce a candidate. Run
`python scripts/diagnostics/inspect_fmc_fqdn_crosswalk.py <backup.tar>` to
recount without exporting source values.

### Access-rule Safe Search and logging

Safe Search is now a dedicated rule field in preview and Excel. All 849 archived
firewall-rule occurrences had an explicit false value and no action value.
Native action codes are retained without assigning an effective behavior.
Rule logging preserves explicit flags and records null, absent and unverified
field states in Additional Settings. Global-logging flags remain separate from
per-rule flags. The archive does not establish effective logging or delivery.

### Zone type and realm visibility

The 46 archived security-zone records carry the native type `routed`.
Preview and the backup Zones worksheet retain the explicit token. Malformed
tokens are left unverified. The 10 identity-realm records carry a separate
numeric `hidden` flag, which is projected as a boolean when valid. It does
not change the realm's enabled state or establish effective identity policy.

The acceptance check compares both pool ID and name for remote-access profile
links. This also supports name-only LINA references without inventing IDs.
Revision 368 passed the structural acceptance run. Semantic acceptance remains
unverified.

### Revision relationship cross-check

The revision reader cross-checks map edges against explicit `refUuids`,
policy fields and ordered rule references. A rule-mediated match requires a
unique rule record in the same revision. Policy evidence records the source
field path and matching map tables. These matches do not create definitions or
establish deployment state. Ambiguous UUID encodings remain unverified.

Across the supplied 23 revisions, the cross-check found 63,836 distinct
per-revision `OBJECT_OBJECT_MAP` edges with an explicit `refUuids` path.
The table contained 63,942 rows. It found 2,691 matched edges in
`POLICY_OBJECT_MAP` and 2,208 in `CSM_POLICY_OBJECT_MAP`, from 5,116 and
5,624 rows respectively. These counts include repeated snapshot occurrences
and count distinct edges within each revision. Unmatched rows remain
unverified. The two policy maps can describe the same edge.

The 23 `DOMAIN_HIERARCHY` rows had 11 UUID matches to same-revision domain
definitions and null parent IDs. The matches are shown with domain evidence.
They do not establish a parent hierarchy. `DEVICE_OBJECT_MAP` had no rows.
`DEVICE_POLICY_MAP` contained 312 rows, but no explicit device and
NGFWPolicy UUID pairs corroborated the map. Policy and device identity
candidates remain separate from deployment verification.

The indexed archive reader retains the manager dumps used by the settings
reader, including discovery and classification tables. Indexed and direct
reads are covered by a regression test. Manager evidence remains scoped to
the backup and does not establish applicability to a selected revision.

The manager `domain_control_info.domain_uuid` matched 11 archived domain
occurrences using the network byte order. This is a manager ID candidate
alongside the revision hierarchy evidence. The manager `ng_policy_ref` and
`de_policy_ref` dumps contained schemas without rows in this archive.

An independent comparison of the device-policy map against manager pairs
found 306 matches with `active_device_policies` and 235 with
`device_policy_ref`. The reader requires source UUID anchors to select a
map encoding and multiple matching pairs to select a manager encoding.
Manager matches remain candidates, including when the device is not
observed in the selected revision. They do not establish live deployment.
Of the 306 matched occurrences, 109 had a device UUID in the selected
revision and 197 did not. The projected policy definitions contained 262
of the policy UUIDs. The remaining 44 were not observed in that projection.
The six rows without a manager pair matched the manager sensor inventory
and clustered-device UUIDs. Their policy UUIDs were present in the selected
revision. These remain map and identity candidates without a manager pair.
The full structured-only analysis covered all 23 revisions.

The raw SQLite source-row UUID comparison found 96 object-map owners absent
from all inspected revisions and 10 observed only in another revision.
For `POLICY_OBJECT_MAP`, 2,830 owner occurrences were present in the same
revision and 2,286 only in another revision. For `CSM_POLICY_OBJECT_MAP`,
2,393 were present in the same revision, 1,972 only in another revision,
and 1,259 were absent. These counts describe UUID presence, not verified
relationships. Cross-revision IDs are never used to fill selected-revision
references.

Run `python -m scripts.diagnostics.inspect_fmc_relationships <backup.tar>`
to repeat the structured-only candidate counts. The output contains aggregate
counts only. It excludes source identifiers and does not validate live state.

### Full-scope review

The full-scope check runs the application analysis for each selected revision
with its recommended LINA member, VMS snapshot and manager evidence. Run
`python -m scripts.diagnostics.inspect_fmc_full_scope <backup.tar>` to count
projected records and resolved and unresolved references. The output contains
counts, source-plane labels and field paths. It does not contain source values.
Counts repeat objects across revisions and can include multiple source planes.

ACP advanced intrusion defaults reference the same-revision intrusion policy
and variable set. They are resolved independently of the default action and
individual rule selections. The supplied backup contained 23 explicit
references to each kind. The preview and resolved-reference export retain the
owner and target identities.

VMS identity realms now have typed, revision-scoped definitions. VPN profile
references use their native numeric IDs in the VMS scope. Names and definitions
from the deployment UUID namespace are never substituted. Directory
credentials and local user records are excluded.

Selected LINA local pools are projected from explicit IPv4 ranges or IPv6
prefix and count definitions. Group-policy and tunnel-group pool references
resolve by name within the selected member. Duplicate names remain ambiguous.
Group-policy pool lists retain their source order. No subnet mask is supplied
when the source omits it. The
[Cisco pool command reference](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/I-R/asa-command-ref-I-R/int-ipu-commands.html)
describes the IPv4 form.

The manager file catalog is separate from revision configuration. The supplied
dump contained 250 file-rule records, four groups, 59 group memberships and
250 file-type memberships. Of the group memberships, 52 rule IDs matched a
unique manager rule and seven had no observed rule. All 59 group IDs and all
250 file-type rule IDs matched. The catalog export includes these link
statuses without signature content. No deployed file policy or assignment is
inferred from these links. Manager SSL rule and action tables likewise do not
establish a selected-revision policy assignment.

The geolocation country list is a catalog. Its 5,842 entries across revisions
did not establish geographic selectors in the inspected policy records.
Catalog presence does not establish policy use. Source-only LINA commands
remain distinct from FMC deployment objects. The parser handles explicit
TCP-intercept statistics and SIP provisional-media timeout settings without
inferring device defaults. See the Cisco
[ASA command reference](https://www.cisco.com/c/en/us/td/docs/security/asa/asa-cli-reference/T-Z/asa-command-ref-T-Z/m_ta-tk.html)
for the command forms. ASA syntax alone does not establish FTD feature parity.
The LINA parser also preserves explicit debug-trace persistence and the FMC
logging selector. The Cisco
[FTD logging example](https://www.cisco.com/c/en/us/support/docs/security/secure-firewall-threat-defense/222874-configure-ftd-data-interface-for-syslog.html)
shows the named FMC logging selector.

The 56 GeolocationConfiguration records contained 33 empty master lists and
23 null master lists. Across 849 FirewallRule records, the source and
destination dynamic-object lists and ISE security-group tag lists were empty.
The file-policy and user selectors were null. These observations apply to
the supplied archive and do not establish support for populated selectors in
other backups.

The final application run analyzed all 23 revisions. It projected all 12
selected LINA pool definitions and resolved 12 LINA pool references. All 460
inspected global logging statements were recognized. Coverage remains partial
for the major configuration areas. The selected revisions provided NAT
evidence in eight cases and routing evidence in ten.

The raw selected-revision rule cross-check found 794 source-zone and 645
destination-zone references with a same-revision SecurityZone definition.
Another 174 source-zone and 224 destination-zone references had no matching
definition in the inspected revision records. The same check found 186
matching CloudCategory references and 124 without a matching definition.
Six URL-list references matched and four did not. These counts include
assigned and standalone rules. Missing definitions are not filled from another
revision. The interface resolver also reported 112 references outside the
explicit device scope. These remain out of scope.

The archive does not prove live deployment, effective policy inheritance,
external directory state or operational VPN status. Full file and decryption
policy definitions cannot be reconstructed from the manager catalog or the
limited VMS settings. These remain unverified until a matching supported
management export or authorized live evidence is available.
