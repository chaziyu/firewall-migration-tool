# FMC backup reader (experimental)

The local diagnostic reader supports the observed outer TAR / filebackup.tar.gz / device archive layout. It indexes archive groups and numeric revisions, then inspects the selected revision's SQLite deployment and companion databases. Counts are database evidence, not verified configured object counts. No deployment status or physical device UUID is inferred from a numeric directory.

From the repository root after installing the project:

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar"
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --device 1 --revision 260
```

The diagnostic reports counts and recognized record types without exporting raw JSON, CLI, authentication fields or credentials. It uses bounded sequential decompression, rejects unsafe paths/links/duplicates, reads SQLite in immutable read-only mode, and deletes selected temporary artifacts on exit. It does not change the normal source upload limit. The local UI uses a separate archive transport.

## Experimental partial Excel export

For a selected revision with a deployment database:

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --device 1 --revision 260 --excel "FMC-preview.xlsx"
```

The workbook reuses the existing Cisco FTD model, reference resolution and Excel exporter. Only recognized object/group, service, zone, interface and ordered ACP shapes are mapped. Unknown selector values, default actions and native field semantics remain unverified; the workbook is explicitly partial. Do not use it for policy simulation, security audit decisions, migration or proof of active state. Binary UUIDs are decoded only after database-local corroboration of at least two distinct explicit UUID anchors and no conflicting sampled pairs. Missing rule references are not filled from the rule cache. Local Read Config UI is experimental; hosted and browser-only modes are not enabled.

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

The targeted synthetic GitHub Actions workflow is restricted to the FMC feature branch on pushes and can also be triggered manually. It runs compileall, scoped Ruff and the FMC backup pytest files using synthetic data. It does not perform actual customer-backup acceptance or publish any artifacts.

## Inventory-first discovery

The local upload now profiles bounded deployment packages in the same archive scan (up to 128 packages, 16 MiB each, 128 MiB aggregate compressed and 512 MiB aggregate database bytes). It returns source record counts and candidate identity only; mapped counts remain unavailable until a revision is analyzed. Unprofiled revisions are unknown, not empty. CLI prefix evidence provides hostname candidates and command-family counts. A unique plausible KEY_FULL filename or unique plausible CLI member can be recommended automatically, subject to hostname conflict checks; these remain unverified heuristics, not authoritative running configuration. Snapshot filename timestamps are candidates only. No complete parsed models or deployment databases are retained during profiling.

The optional sensor inventory parser reads bounded db.sensor.dump.gz as literal MySQL rows, never executes SQL, and matches its explicit uid to a unique deployment device UUID candidate. Names, IPs, model and firmware are archive metadata candidates, not current device state. Unknown dump grammar or conflicting rows fail closed.

A single trailing comma in the sensor IP field is accepted. Multiple addresses
remain unknown. When a unique policy device UUID is also present among the
interface UUIDs, additional interface UUIDs are retained as a conflict and the
policy device remains an inventory candidate. Disjoint or multiple policy
identities remain unverified. The descriptive model is preferred over the numeric
model code when both are available.

The Read Config selector replaces the upload landing after indexing. It shows candidate device name, management IP, model, snapshot date and compact status. Filters expose optional found counts (mapped counts are explicitly unavailable during metadata-only discovery) and CLI evidence. Select a row and choose Read Config, or double-click the row. Revision and CLI overrides are advanced options. On desktop the table owns scrolling. Select another firewall returns from the report header without uploading again. One staged local archive is retained until replacement/reset/deletion/idle expiry; each selected report receives a separate token to prevent stale preview/export requests from accessing another revision. Zero extracted records in the overview display Unknown for backup-only coverage (not confirmed empty).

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

Metadata-only discovery counts database types and reads identity/HA records without mapping every revision. Native/local staged workspaces retain selected deployment packages, companion databases, snapshot candidates and CLI-like members during the validated archive scan, bounded to 512 MiB of private temporary disk. If the requested member set is not fully retained, selection falls back to the existing bounded validated stream. The original archive identity is checked before either path; all retained files are removed on workspace deletion or expiry. Browser-mounted workspaces continue streaming without the artifact disk cache to avoid additional WASM memory use. Sensor and manager metadata are reused only within the current backup workspace. Manager relationships remain revision-unverified.

Measure the actual metadata-profile stage, selected database extraction, native mapping, revision links, LINA, manager metadata, derived views, validation and deferred rows with the count-only local benchmark:

```powershell
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --benchmark --device 1 --revision 260
python -m fwmigrate.application.source.fmc_backup_cli "C:\path\FMC_Backup.tar" --benchmark --device 1 --revision 260 --no-artifact-cache
```

The profile timing includes the deployment-profile subset; do not add that subset to the enclosing scan time. Selected temporary-disk metrics include whether the artifact cache was used. Run each mode multiple times under equivalent conditions. The benchmark excludes HTTP upload, WebView2 rendering and Excel generation; use actual runtime acceptance for those stages. Reported memory samples are not a measured process-wide peak on every platform. No speedup is assumed until actual-backup measurements are available.



## Local workspace processing controls

Local and desktop workspaces check temporary disk capacity before staging and skip artifact retention when remaining disk space would be insufficient for selected databases. The 512 MiB retention ceiling is unchanged. Optional owner-scoped operation tokens report upload, indexing and analysis stages; cancellation is cooperative at archive reads, upload chunks and analysis phase boundaries, not a forced interruption of SQLite work. Browser-local processing retains its worker transport. Local and desktop exception logging excludes raw exception messages and tracebacks. Selected revision replacement releases the prior model; cached selections verify archive identity. Actual runtime measurements remain required.



## Native desktop direct intake

In Read Config, choose **Cisco FMC** and browse files. Desktop mode uses the native picker when the bridge supports it, while Local Web uses the browser picker. Auto Detect remains the default; selecting Check Point reveals configuration export and native backup choices in supported local runtimes. The native picker registers a purpose-bound, short-lived one-time token using a native-only authentication header. The same-origin renderer submits the opaque token, never a filesystem path. The backend checks file identity and reads the original archive without staging another full TAR; the original file is never deleted. Changing or removing the archive invalidates the selection. Drag-and-drop and ordinary browser picking retain the existing binary upload fallback. Actual packaged Windows acceptance is required before claiming the direct path is production-ready.
