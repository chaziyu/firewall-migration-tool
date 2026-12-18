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

The local upload now profiles bounded deployment packages in the same archive scan (up to 128 packages, 16 MiB each, 128 MiB aggregate compressed and 512 MiB aggregate database bytes). It returns source and mapped record counts separately; unprofiled revisions are unknown, not empty. CLI prefix evidence provides hostname candidates and command-family counts. A unique plausible KEY_FULL filename or unique plausible CLI member can be recommended automatically, subject to hostname conflict checks; these remain unverified heuristics, not authoritative running configuration. Snapshot filename timestamps are candidates only. No complete parsed models or deployment databases are retained during profiling.

The optional sensor inventory parser reads bounded db.sensor.dump.gz as literal MySQL rows, never executes SQL, and matches its explicit uid to a unique deployment device UUID candidate. Names, IPs, model and firmware are archive metadata candidates, not current device state. Unknown dump grammar or conflicting rows fail closed.

The Read Config selector uses the shared searchable table with candidate device name, management IP, model, snapshot date and mapped/found counts. Revision and CLI overrides are advanced options. One staged local archive is retained until replacement/reset/deletion/idle expiry; each selected report receives a separate token to prevent stale preview/export requests from accessing another revision. Zero extracted records in the overview display Unknown for backup-only coverage (not confirmed empty).

The deployment reader checks the two supported UUID byte orders against sampled explicit JSON UUIDs in the same database. Only a unique encoding corroborated by at least two distinct anchors is used for binary-only rule and policy identifiers; otherwise UUIDs remain unverified. This is not a cross-revision identity inference. Unsupported record shapes remain partial.

The reader also retains explicit device-policy pairs from the selected revision's
`policy.db` and matching manager-level relationship candidates. These links do
not establish that a policy UUID corresponds to a deployment ACP. Numeric string
group flags and marked FQDN literals are supported. LINA objects use a separate
namespace, and unique interface matches can contribute archived addresses.
Partial topology evidence does not report missing parents as confirmed errors.
