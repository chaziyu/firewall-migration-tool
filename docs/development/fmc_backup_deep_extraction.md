# FMC backup deep extraction

The offline reader projects selected configuration from the deployment database, LINA evidence and the revision-bound VMS snapshot. These are separate source planes. The reader remains experimental and partial. An archive group is not a verified device identity. No live deployment or enforcement is established.

## Reproduce locally

Use a private archive path and an explicitly selected group and revision. Keep all generated diagnostics and workbooks outside the checkout.

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "<backup.tar>" --device <group> --revision <revision> --acceptance
python -m fwmigrate.application.source.fmc_backup_cli "<backup.tar>" --device <group> --revision <revision> --benchmark
python scripts/diagnostics/inspect_fmc_backup.py "<backup.tar>" --device <group> --revision <revision> --mode all --output "<private-directory>"
python scripts/diagnostics/inspect_fmc_manager_schema.py "<backup.tar>" > "<private-directory>/manager-schema.json"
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

The opt-in manager scan found 330 dump members. It inspected 32 allowlisted schema candidates and grouped the remaining 298 as unclassified. The selected deployment inventory contained 8,030 object rows and 10 policy rows. The diagnostic inventory includes additional auxiliary rows with a different denominator.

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

The archive contained 330 manager dump members. The bounded scan found 286 schema candidates, 42 headers not observed and two size-limited members. The revision 368 deployment and policy databases contained 47 and 19 tables respectively. Unclassified payloads remain unparsed.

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

The local archive yielded 330 members, 286 readable candidates and 248 distinct signatures. Triage classified 53 configuration candidates, 12 relationships, 40 operational/cache members, 99 internal/catalog members, 6 sensitive members and 76 unclassified readable members. Another 44 headers were unavailable or limited. These classifications guide review and do not establish row semantics. Existing sensor and relationship readers remain manager-scoped.

The ownership crosswalk groups explicit policy, interface, HA and manager UUID evidence. It retains interface and domain identifiers where present. A manager match or HA role does not establish revision applicability. Conflicting device candidates remain conflicting. See `Archived Device Ownership` in CLI Source Evidence and the preview source metadata.

### ACP encodings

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

### Local validation

The two selected revisions passed structural acceptance with workbook readback. The primary selection retained 59 access rules and 12 out-of-scope references. The routing selection retained 21 access rules and seven out-of-scope references. The 10 decoded destination literals had no direct deployment value match. A recognized encoding alone does not establish rule equivalence.

The primary selection contains 28 VMS NAT records and 28 LINA NAT records. Manual and object-section evidence remain separate. All 17 VMS and 17 LINA static routes had unique destination candidates, with scope and full equivalence unverified. No canonical records were merged. The routing selection had no static NAT or route evidence; recognized dynamic routing statements remain partial.

The private acceptance exports and diagnostic matrices contain the detailed counts and field outcomes. Run the diagnostics locally and keep their outputs outside the checkout. Full regression results and timing depend on the local environment. Structural checks do not establish live-device parity.

## Typed settings projections

FMC Settings uses grouped configuration rows from `system_reporting.py`. Each row carries a category, value, optional qualifier and unit, source plane, status and source references. Identical observations within a source plane share a row with all references retained. Conflicting values and observations from different planes remain separate. Archive ownership and active state remain unverified.

LINA timeout pairs retain supported qualifiers. Logging message IDs, destination interfaces, SNMP versions and ports, and explicit DNS groups are projected without credentials. Native platform table records keep their allowlisted fields together. Missing values and unrecognized table fields do not establish disabled settings. Raw native identifiers remain available through source references and diagnostics.

Protocol inspection, interface MTU and routing statements have separate projections and workbook sheets. Protocol inspection preserves line-based hierarchy and binding evidence. A service-policy statement does not establish enforcement or an intrusion policy. MTU and routing records do not establish a verified device assignment.

Preview, CSV and the configuration sheets use the same projection functions. Full workbook evidence remains available in the existing evidence sheets. The Settings print stylesheet hides navigation, search and collapsed evidence, and repeats table headers. Print pagination depends on the browser and paper settings.

The parser reads bounded archive evidence without executing archive SQL or deserializing EOStore payloads. It does not infer relationships from matching names, establish live state, or resolve ambiguous device ownership. Unsupported syntax and native fields remain subject to the existing coverage limits.

### Settings reader

The System & Logs Settings reader uses the existing tab bar and shared DataTable component and styles for scalar settings, timeouts and structured records. Its Settings, High Availability, Logging, SNMP and Session Timeouts tabs select the corresponding archived observations. The presentation metadata in `settings_presentation.py` supplies labels and structured entity fields alongside the existing projection. It does not change archive extraction.

Failover links group compatible fields within an explicit source context and plane. Conflicting observations remain separate. This grouping does not establish device ownership or live HA state. SNMP management-station evidence stays separate from LINA host observations. Access-control logging resolves destinations only as scoped candidates.

Scalar source details and table row details retain provenance. The original logging evidence remains under Diagnostics & Coverage. Table CSV downloads contain the selected filtered rows and structured columns. Browser printing produces a non-interactive view of every available Settings tab, including the archive identity and uncertainty caveat. Full Excel retains the existing evidence sheets.
