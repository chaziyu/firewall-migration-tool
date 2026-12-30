# FMC backup reader (experimental)

See [deep extraction](fmc_backup_deep_extraction.md) for VMS evidence, the mapping crosswalk, manager schema diagnostics and measured limitations.

See [Cisco Quick Search](fmc_quick_search.md) for search scope and lifecycle.

The local diagnostic reader supports the observed outer TAR / filebackup.tar.gz / device archive layout. It indexes archive groups and numeric revisions, then inspects the selected revision's SQLite deployment and companion databases. Counts are database evidence, not verified configured object counts. No deployment status or physical device UUID is inferred from a numeric directory.

From the repository root after installing the project:

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar"
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --device 1 --revision 260
```

The diagnostic reports counts and recognized record types without exporting raw JSON, CLI, authentication fields or credentials. It uses bounded sequential decompression, rejects unsafe paths/links/duplicates, reads SQLite in immutable read-only mode, and deletes selected temporary artifacts on exit. It does not change the normal source upload limit. The local UI uses a separate archive transport.

## Source package architecture

REST acquisition lives in `collection/cisco_ftd/fmc/rest/` and TAR readers in
`collection/cisco_ftd/fmc/backup/`. The corresponding vendor REST adapter and
extractors are in `vendors/cisco_ftd/fmc/rest/`; TAR mappings remain in
`vendors/cisco_ftd/fmc/backup/`, with revision-bound VMS extraction in `snapshot/`.
TAR session ownership, progress and workflow orchestration are in
`application/source/cisco_ftd/fmc/backup/`. The CLI entry point stays unchanged.

Both source paths converge on `CiscoFTDConfig` and `analyze_ftd_config()` in
`vendors/cisco_ftd/source_analysis.py`, which builds derived views, inventory and
validation before returning `FTDSourceResult`. Archive coverage remains partial
and distinct from REST collection accounting. Model classes are organized under
`model/objects/`, `model/network/`, and `model/policies/` where applicable;
public model names and serialized fields remain unchanged.

## Experimental partial Excel export

For a selected revision with a deployment database:

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --device 1 --revision 260 --excel "FMC-preview.xlsx"
```

The workbook reuses the existing Cisco FTD model, reference resolution and Excel exporter. Recognized source records include objects and groups, services, zones, interfaces, ordered ACP rules, NAT and additional archived device, routing, inspection and policy evidence where supported. Mapping and reconciliation details are documented below. Unknown selector values, default actions and native field semantics remain unverified; the workbook is explicitly partial. Do not use it for policy simulation, security audit decisions, migration or proof of active state. Binary UUIDs are decoded only after database-local corroboration of at least two distinct explicit UUID anchors and no conflicting sampled pairs. Missing rule references are not filled from the rule cache. Local Read Config UI is experimental; hosted and browser-only modes are not enabled.

## Archived device metadata and manifest candidates

The selected deployment reader retains candidate device UUIDs from NGFWPolicy and NGFWInterface, archived NGFWHA member UUIDs, and domain records. Conflicting device identifiers are not resolved arbitrarily. This evidence is not a verified mapping to the physical firewall or live HA state; firmware, hostname and manager-wide inventory still require a validated metadata crosswalk.

The archive index recognizes a narrow manifest form: an explicit running-config command and one file descriptor directly paired under the same XML parent. It resolves only exact paths inside the same revision. The XML is bounded, parsed as passive data, and rejects DTD/entity declarations. If a single candidate exists, Excel extraction attempts it automatically and marks it MANIFEST_CANDIDATE, not verified. Otherwise, use manual selection. The real manifest pairing and reference encoding still need acceptance against the original archive.

## Manually selected LINA evidence

Use `--list-members` with a device and revision to inspect local member names. After independently identifying a CLI artifact, add `--lina-member "<exact indexed member path>"` to the Excel command. Recognized interface and static-route statements are passed to the existing FTD CLI parser, with original line offsets and explicit manual/unverified provenance. Common LINA manual, object and after-auto NAT statements reuse the ASA NAT command evaluator. Unsupported PAT pools, service translations and complex modifiers are counted, not projected as complete rules. NAT operands retain a separate LINA namespace; effective order and FMC object correspondence are unverified. No raw CLI or secret-bearing unmodeled statements are exported. Do not interpret the selected file as a complete running configuration. The reader also retains explicit hostname/LINA version candidates, IPv4 SSH/HTTP management statements, crypto-map and IKE bindings, tunnel-group types and webvpn interface statements. These are archived evidence, not complete VPN policies or management reachability. FMC/FTD software versions, dynamic routing, full VPN semantics and compiled ACLs remain unmapped. The workbook CLI Source Evidence sheet includes these records; backup inventory is marked partial.

## Remaining acceptance gates

- Validate actual backup layout and group/revision counts locally. Numeric directory IDs are not device identities.
- Verify sanitized field values, UUID byte order, policy rule-set ordering, deployment state, group membership and scope before mapping to CiscoFTDConfig.
- Identify authoritative CLI using the manifest rather than concatenating candidate files; reuse compatible FTD/LINA parsing and retain compiled ACLs separately from ACP.
- Validate the experimental session-scoped binary intake, coverage, device selection and existing reporting against the actual backup. Do not enable unsupported analysis/audit as complete.
- Test malicious/sparse archives, cross-version behavior, actual backup resource use and same-snapshot REST/CLI parity. Do not commit customer backups or diagnostics containing secrets.

## Local Read Config transport

The loopback-only experimental API accepts a raw TAR body up to 4 GiB, stages it in private temporary storage and returns numeric archive groups/revisions. Select one revision; the raw upload is removed after analysis. Only the selected partial analysis remains in a single process-local workspace for deferred policy preview and Excel export. Workspace access is scoped to the existing signed session plus an opaque token; explicit reset/deletion and 15-minute idle expiry remove retained state. Hosted and browser-only modes are not supported. Waitress may spool the incoming body independently before Flask processes it; allow sufficient temporary disk space. Normal source limits remain unchanged. No migration/audit/PM endpoints consume this backup workspace.

In Local / Desktop Read Config, drop the .tar into the existing upload box or browse using the browser file picker. The archive-group/revision selector requires explicit selection; revisions without deployment packages are disabled. The existing Cisco FTD preview and Excel action are reused, with a persistent partial-source warning. Unknown ACP selectors are displayed as Unknown rather than Any. Backup preview state and its opaque token are not persisted to the browser workspace. Chat, migration and unsupported live analysis are not enabled for the backup. Return to the selector to switch revisions without reuploading; upload again after session expiry.

If the manifest cannot establish a CLI reference, a bounded prefix scan identifies CLI-like files (at least two command families). The optional selector permits one same-revision candidate, never automatic concatenation. This is heuristic evidence only and can miss valid members. No samples or raw CLI are sent to the browser. Selecting a new archive or resetting the workspace clears the previous token.

## Count-only local acceptance

The acceptance diagnostic reports archive group/revision counts, allowlisted type counts, mapping issue counts, partial coverage, phase timings and optional process RSS/Windows peak working set (when psutil is installed). For a selected revision it generates an ephemeral workbook, reads it back and checks row counts against the model. It does not retain a workbook, print object names, raw SQL, addresses, UUIDs, CLI samples, or archive paths. Expected counts are specific to the tested archive, not universal defaults. A structural pass is not a semantic or live-state pass.

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --acceptance --expected-groups 19 --expected-revisions 23
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --acceptance --device 1 --revision 260
```

Use `--list-members` locally and optionally add `--lina-member` after confirming a candidate. Only share count-only output after reviewing it. Compare objects, ACP rule ordering, interface addresses, routes and NAT against a same-revision REST/CLI export before considering the reader production-ready. Check desktop upload, session reset and workbook generation on the actual Windows installation; no benchmark is claimed before that run.

The manual Regression workflow covers FMC backup tests in its backend and fallback suites. For focused local testing, run the FMC backup pytest files under `tests/collection/cisco_ftd/`, `tests/application/`, `tests/vendors/cisco_ftd/fmc/backup/` and `tests/web/` using synthetic data. These checks do not establish actual customer-backup acceptance.

## Inventory-first discovery

Interactive upload now indexes archive groups and revisions without unpacking deployment databases. The explicit profiling diagnostic still profiles bounded deployment packages (up to 128 packages, 16 MiB each, 128 MiB aggregate compressed and 512 MiB aggregate database bytes). The diagnostic returns source record counts and candidate identity only; interactive discovery leaves counts unknown until analysis. Unprofiled revisions are unknown, not empty. CLI prefix evidence provides hostname candidates and command-family counts. A unique plausible KEY_FULL filename or unique plausible CLI member can be recommended automatically, subject to hostname conflict checks; these remain unverified heuristics, not authoritative running configuration. Snapshot filename timestamps are candidates only. No complete parsed models or deployment databases are retained during profiling.

The optional sensor inventory parser reads bounded db.sensor.dump.gz as literal MySQL rows, never executes SQL, and matches its explicit uid to a unique deployment device UUID candidate. Names, IPs, model and firmware are archive metadata candidates, not current device state. Unknown dump grammar or conflicting rows fail closed.

A single trailing comma in the sensor IP field is accepted. Multiple addresses
remain unknown. When a unique policy device UUID is also present among the
interface UUIDs, additional interface UUIDs are retained as a conflict and the
policy device remains an inventory candidate. Disjoint or multiple policy
identities remain unverified. The descriptive model is preferred over the numeric
model code when both are available.

The Read Config selector replaces the upload landing after indexing. It shows a bounded CLI hostname candidate (or numeric archive ID), revision, snapshot date and deployment availability. Optional CLI evidence and deployment filters remain. Management IP, model, HA membership and counts are resolved in the selected report, not by opening every deployment database. Select a row and choose Read Config, or double-click the row. Revision and CLI overrides are advanced options. On desktop the table owns scrolling. Select another firewall returns from the report header without uploading again. One staged local archive is retained until replacement/reset/deletion/idle expiry; each selected report receives a separate token to prevent stale preview/export requests from accessing another revision. Zero extracted records in the overview display Unknown for backup-only coverage (not confirmed empty).

Adjacent HA rows are shown only when unique candidate identities corroborate the same explicit archived membership. Roles describe archived evidence and do not establish live HA state. Conflicting or incomplete evidence remains ungrouped.

The deployment reader checks the two supported UUID byte orders against sampled explicit JSON UUIDs in the same database. Only a unique encoding corroborated by at least two distinct anchors is used for binary-only rule and policy identifiers; otherwise UUIDs remain unverified. This is not a cross-revision identity inference. Unsupported record shapes remain partial.

The reader also retains explicit device-policy pairs from the selected revision's
`policy.db` and matching manager-level relationship candidates. These links do
not establish that a policy UUID corresponds to a deployment ACP. Numeric string
group flags and marked FQDN literals are supported. LINA objects use a separate
namespace, and unique interface matches can contribute archived addresses.
Partial topology evidence does not report missing parents as confirmed errors.

## Reference resolution and NGFW evidence

The selected archive revision is the boundary for all reference indexes. Native
UUIDs and LINA names have separate namespaces. An identical name does not
establish identity. LINA definitions retain their original line numbers,
including duplicate definitions. References are indexed before resolution, so
forward and nested groups work. Ambiguity, unsupported syntax and cycles remain
visible. A partial group retains its recognized members and records unparsed
line numbers. Identical LINA network definitions share a target. NAT-only
reopenings retain their lines without introducing a competing address.
Conflicting values, address families or FQDN identifiers remain ambiguous.

The FTD adapter recognizes the [FTD FQDN ID suffix](https://www.cisco.com/c/en/us/td/docs/security/firepower/command_ref/b_Command_Reference_for_Firepower_Threat_Defense/s_4.html)
and the optional [ASA family qualifiers](https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/configuration/firewall/asa-916-firewall-config/access-objects.html).
It preserves the operand, identifier and line without DNS lookups. Numeric
IPv4 operands in FQDN commands remain explicitly unverified. Native single-label
names require an explicit value and numeric FQDN marker. Network groups retain
validated literal addresses separately from member UUIDs.

Active, non-deleted CloudCategory records use their UUID and explicit mnemonic.
Category indexes and manager-wide records cannot substitute for a missing UUID.

Native zone references retain the enclosing sensor UUID. An interface is linked
to a zone only when the revision and explicit device evidence agree. Domain
ownership is retained when present. With a policy device candidate, missing
interfaces on sensors outside the revision's policy, interface and HA evidence
remain visible as out of scope. This does not establish live membership.
The companion map reader corroborates byte
order against explicit same-revision edges. An edge does not establish a target
definition. Manager-level links remain candidates. Object overrides and policy
inheritance remain unverified without sufficient scoped evidence. EOStore
payloads are not deserialized.

The archived ACP projection retains rule order, duplicate references, explicit
actions and enabled flags. Missing or unsupported selectors remain unknown.
Inspection policies, variable sets and list objects are mapped only through
recognized shapes. Snort version is recorded from the native type. Configured
references do not establish assignment or operational state. File hash payloads
and credentials are not included in reports.

Selected LINA interfaces, routes, NAT and allowlisted system and VPN statements
are archived evidence. A CLI candidate remains unverified. Interface evidence
is deduplicated only with a unique explicit device and interface match and no
additional CLI fields. NAT names
resolve within the LINA namespace only. Effective NAT ordering, complete VPN
configuration and live state remain unverified. LINA version is not FTD firmware.
Interface reconciliation records both source locations. Native fields remain
unchanged when the archived CLI contains additional or conflicting values.
Logging and failover statements retain only recognized, non-secret fields.
Logging syntax is checked against the [Cisco ASA 9.16 syslog guide](https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/configuration/general/asa-916-general-config/monitor-syslog.html).
Archived HA membership is available in the HA section and the Full Excel
Native Sources sheet. It does not establish current failover state.

## Native reporting coverage

Read Config uses the same grouped tables for REST and archived records. A positive deferred count makes a subsection available before its rows load. The legacy combined inspection response remains available for compatibility. The UI counts the dedicated policy subsections once.

| Evidence | Archive mapping and remaining limits | Report and Full Excel |
| --- | --- | --- |
| Intrusion, network analysis, DNS, prefilter and variables | Typed policies and recognized rules. Native rule classification and discovery configuration remain outside the selected mapping. | Security Profiles and Policies & NAT, Inspection Policies and Native Sources |
| ACP, Security Intelligence and URL | Explicit advanced policy UUIDs, DNS association, recognized list UUIDs, categories and URL objects. Pseudo-rule behavior remains unverified. | Policy, profile and object subsections, ACP Rules and Native Sources |
| Identity and authentication | Identity policies, realm type, enabled state, directory count and selected intervals. Directory credentials are excluded. | Users & Auth and Native Sources |
| Device and logging | Selected NGFW flags, timezone, alert and syslog settings, policy logging and rule flags. Additional platform settings remain unverified. | System & Logs, Native Sources, ACP Rules and CLI Source Evidence |
| HA and VPN | Archived HA candidates and supplementary LINA statements. REST can provide typed site-to-site and remote-access policies. CLI evidence cannot establish those policies. | System & Logs and VPN, Native Sources and CLI Source Evidence |

FMC coverage distinguishes partial evidence from unavailable families. Only an explicitly complete collection with a zero count confirms an empty collection. A missing deployment type cannot establish a disabled feature. File lists, external CA records, geolocation configuration and URL reputation records do not establish typed file policies, certificate trust or effective enforcement.

## Reports and checks

Preview uses deferred sections for unresolved references, generated objects,
inspection policies, security intelligence, system settings and archived VPN
and HA evidence, including interface reconciliation. Generated objects remain accessible separately. The unresolved
reference projection supplies the same status, reason and scope evidence to
preview, CSV and the Full Excel **Unresolved References** sheet. Missing source
targets carry the incomplete-backup caveat.

Selected-revision acceptance checks record discovered, mapped, rejected and
unsupported counts by type. They also record reference counts by source plane
and field, corroborated map counts, partial coverage, timings, process memory
when available, and temporary disk use. The workbook is temporary and its
reference rows are read back against the preview. Acceptance compares deferred rows with the eager projection and typed record counts with Native Sources. CSV round-trip checks use
the same projected fields. These checks establish structural parity only.

```powershell
.\.venv\Scripts\python.exe -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --acceptance --device 1 --revision 260
```

Keep customer backups and diagnostic reports outside the repository. Compare
against a same-revision authoritative export before claiming semantic or
deployment compatibility.



## Local archive performance

Interactive discovery scans TAR headers, manifests and bounded CLI prefixes only. All three runtimes extract the selected revision's artifacts into bounded temporary storage after explicit selection; only the current analysis is retained. The validated outer TAR member locations are reused for selected extraction and sensor/manager metadata, avoiding repeated outer header scans. The nested gzip still requires sequential decompression. Full profiling and optional artifact retention remain available only in explicit diagnostics. Original archive identity is checked before and after processing; workspace reset and expiry remove retained state. Manager relationships remain revision-unverified.

Measure the actual metadata-profile stage, selected database extraction, native mapping, revision links, LINA, manager metadata, derived views, validation and deferred rows with the count-only local benchmark:

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --benchmark --device 1 --revision 260
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --benchmark --device 1 --revision 260 --no-artifact-cache
```

The profile timing includes the deployment-profile subset; do not add that subset to the enclosing scan time. Selected temporary-disk metrics include whether the artifact cache was used. Run each mode multiple times under equivalent conditions. The benchmark excludes HTTP upload, WebView2 rendering and Excel generation; use actual runtime acceptance for those stages. Reported memory samples are not a measured process-wide peak on every platform. No speedup is assumed until actual-backup measurements are available.



## Local workspace processing controls

HTTP-staged workspaces check temporary disk capacity before staging; direct-mounted archives do not create an eager artifact cache. Explicit profiling diagnostics retain the existing bounded artifact cache. Optional owner-scoped operation tokens report upload, indexing and analysis stages; cancellation is cooperative at archive reads, upload chunks and analysis phase boundaries, not a forced interruption of SQLite work. Browser-local processing retains its worker transport. Local and desktop exception logging excludes raw exception messages and tracebacks. Selected revision replacement releases the prior model; cached selections verify archive identity. Actual runtime measurements remain required.



## Native desktop direct intake

In Read Config, choose **Cisco FMC** and browse files. Desktop mode uses the native picker when the bridge supports it, while Local Web uses the browser picker. Auto Detect remains the default; selecting Check Point reveals configuration export and native backup choices in supported local runtimes. The native picker registers a purpose-bound, short-lived one-time token using a native-only authentication header. The same-origin renderer submits the opaque token, never a filesystem path. The backend checks file identity and reads the original archive without staging another full TAR; the original file is never deleted. Changing or removing the archive invalidates the selection. In Desktop Read Config, Auto Detect and drag-and-drop pass the selected file to the launcher through WebView2 additional objects. The launcher checks the selected archive metadata and registers the original TAR through the same native-only route. Check Point backup selections use the separate local-file token route after format selection. Older bridges and files without a local backing path retain binary upload. Registration and identity errors stop the read. Actual packaged Windows acceptance is required before claiming the direct path is production-ready.

## Selected-revision diagnostics and coverage

Run the local diagnostic from the project root using the installed project environment.

```powershell
python scripts/diagnostics/inspect_fmc_backup.py "C:\path\FMC_Backup.tar" --device 1 --revision 260 --mode all
```

Select `inventory`, `schema`, `records`, `fields`, `relationships`, `lina`, or `coverage` to limit the output. The default destination is a group and revision directory under the system temporary directory in `fmc-diagnostics`. Use `--output` to choose a private location outside the checkout. These commands reuse the bounded reader. Comprehensive discovery runs only on explicit invocation. The reports intentionally omit names, source values, CLI lines, database contents, and identifiers. Unrecognized labels are grouped or assigned local aliases. A masked path can represent several fields. JSON array counts include each element. Database and XML inventories describe the observed schema, not configuration completeness.

The record inventory counts deployment objects, policies and auxiliary raw data separately. Some auxiliary values are not JSON. The normal deployment mapper still processes only allowlisted objects and policies. Rule-cache rows are evidence only. Manager assignments and device-policy candidates do not establish the policy in effect on a device. Payload UUID counts are candidate matches. The scoped resolver separately reports successful references and findings.

Read Config shows field outcomes in FMC Coverage. Full Excel includes Extraction Coverage and Resolved References. Field counts are occurrences, not a percentage. Excluded metadata and sensitive fields do not demonstrate extraction. Direct mapping describes the transformation performed and does not certify effective behavior. Empty selectors remain unknown. An explicitly empty group reference list establishes absence of named members only. Native and CLI records remain available for source accounting even when their displayed rows consolidate. The source inventory, generated objects and scoped interface views have different denominators.

Twice NAT service direction requires matching definitions in the selected LINA member. Unsupported rules retain a line and reason. The order observed in that member is independent of configured positions and effective evaluation order. Selected management, DHCP, SLA and routing statements appear as archived evidence in System Settings and CLI Source Evidence. Management settings do not establish reachability. Unsupported grammar, opaque snapshots, absent routing protocols and unverified device associations remain limitations.

Use the existing `--acceptance` command for scoped source-ID checks, deferred preview, CSV serialization, workbook readback, and NAT service operand/order parity. Acceptance does not exercise an interactive browser download or a live firewall.

## Inspection and VPN evidence

Inspection reports retain explicit variable values and exclusions, DNS rules and list references, application filter conditions, Security Intelligence references and access policy profile links. Intrusion Rule Overrides shows supported rule and group metadata from the selected deployment. An empty result does not establish the active rule state. Inspection Settings keeps file, malware and TLS settings separate from deployed policy assignments.

VPN reports include archived topology, endpoint, protected network, IKE and IPsec records where available. Remote access profiles retain explicit address pool links, split tunnel settings and authentication or certificate references. Address Pools shows the associated source records. LINA evidence includes selected crypto map, tunnel interface and ACL clauses. Matching interface names in NAT and routing records provide review context only. They cannot establish reachability, NAT exemption or an effective access decision.

The `inspection_and_vpn` acceptance counts distinguish source records from links. Compare revisions separately. An absent record may reflect incomplete archive coverage. Keep archived associations unverified until independently confirmed.

## Evidence and coverage checks

Field diagnostics count absent, null, empty and populated values separately from mapping outcomes. Counts apply to recognized fields in decoded records. An empty ACP comment or time range list contains no value to extract. An empty selector does not establish a match condition. Coverage reports partial evidence independently for remote access, site-to-site VPN, intrusion, DNS, identity and access policy settings.

The revision link inventory counts matching device IDs and policy candidates separately. A matching policy ID alone cannot corroborate an assignment. Corroboration requires a unique device encoding and at least two distinct explicit pairs in the same revision. Duplicate map rows do not add support. Device-policy pairs cannot resolve group members. Interface findings outside the selected device and HA scope remain visible.

Identity categories and nested rules carry one-based source positions. Prefilter rule positions include slots for malformed IDs. Ambiguous parents remain unassigned. The report preserves explicit service selectors and flags unsupported selector shapes. The acceptance command compares nested preview and workbook evidence.

System Settings and Native Sources label auxiliary model, software version and NTP addresses with a separate raw_data context. They do not override CLI or manager settings. Geolocation dictionary counts describe inventory only. The auxiliary reader skips opaque detector payloads and unknown types. Acceptance and diagnostic output include count-only auxiliary accounting.

## Archived rule IDs and address corroboration

Extraction Coverage distinguishes emitted fields from eligibility checks. Validation only means a field was used to decide whether a source record could be mapped. Masked field shape counts in local diagnostics distinguish null, empty and populated unknown fields without revealing their names or values. Coverage counts are occurrences.

FQDN Evidence on Managed Objects compares explicit numeric identifiers and case-insensitive literals within a single selected revision. Duplicate IDs are ambiguous. Explicitly incompatible families or differing values conflict. Numeric IP operands stay unverified. A manually selected CLI member yields a manual candidate. No DNS lookup occurs. Display consolidation remains separate from this comparison.

Native Rule ID on ACP Rules is the archived integer, independent of the rule UUID and configured position. ACP and prefilter defaults have separate ownership. ACL Evidence reports selected LINA line numbers, observed actions, selection provenance and truncation. Only unique numeric ID candidates with an observed action receive ID_CANDIDATE. Remarks alone, conflicting actions, ambiguous IDs and missing evidence have distinct statuses. None demonstrates an effective decision or policy assignment.

CLI Source Evidence includes selected ACL statement metadata. The collector retains up to 16,384 rows and limits each input line to 8,192 characters. It omits names, operands and remark text. Excluded, unsupported, oversized or excess rows and statements without rule IDs are counted separately. VPN ACL selectors continue through the existing VPN parser. Acceptance compares preview with workbook IDs, FQDN outcomes and individual ACL evidence rows.

## Archived descriptions and system settings

Managed Objects and Object Groups retain safe LINA descriptions with separate line provenance. Native descriptions remain unchanged. Conflicting, sensitive, excess and unbound descriptions are counted. System Settings retains recognized logging, timeout and ARP statements with their source lines. Explicit negation and zero values remain visible. Unsupported fragments are counted without retaining credentials or raw commands.

Read Config groups FMC backup sections by function. The overview counts ACP rules, core address and service objects, and reported interfaces. The interface tree can also show parent references that have no extracted interface record. Policy summaries retain native URL selectors in Details and report missing source-port evidence above the table. System Settings places archived identifiers and metadata in a disclosure. References show resolved archive evidence where available and do not establish live use or safe deletion.

Archived ACL bindings use member-local identifiers. Policy map evidence retains explicit class ownership and attachment scope. A global binding does not establish an ACP assignment. ACL statements without rule IDs remain in Archived ACL Evidence.

Network Discovery retains validated literal networks and explicit object references in source order. Rule descriptions and policy descriptions remain separate. Unrecognized entries retain counts. Extraction Coverage distinguishes projected metadata from count-only directory and compound settings. CA bodies, credentials and identities remain excluded. Archived state and semantic acceptance remain unverified.
