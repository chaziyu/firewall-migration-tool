# FMC backup reader (experimental)

The local diagnostic reader supports the observed outer TAR / filebackup.tar.gz / device archive layout. It indexes archive groups and numeric revisions, then inspects the selected revision's SQLite deployment and companion databases. Counts are database evidence, not verified configured object counts. No deployment status or device UUID is inferred from a numeric directory.

From the repository root after installing the project:

```powershell
python -m fwmigrate.collection.cisco_ftd.fmc.backup_cli "C:\path\FMC_Backup.tar"
python -m fwmigrate.collection.cisco_ftd.fmc.backup_cli "C:\path\FMC_Backup.tar" --device 1 --revision 260
```

The diagnostic reports counts and recognized record types without exporting raw JSON, CLI, authentication fields or credentials. It uses bounded sequential decompression, rejects unsafe paths/links/duplicates, reads SQLite in immutable read-only mode, and deletes selected temporary artifacts on exit. It intentionally does not change the normal source upload limit or enable web/browser ingestion.

## Remaining acceptance gates

- Validate actual backup layout and group/revision counts locally. Numeric directory IDs are not device identities.
- Verify sanitized field values, UUID byte order, policy rule-set ordering, deployment state, group membership and scope before mapping to CiscoFTDConfig.
- Identify authoritative CLI using the manifest rather than concatenating candidate files; reuse compatible FTD/LINA parsing and retain compiled ACLs separately from ACP.
- Integrate session-scoped binary intake, coverage, device selection and existing reporting only after mapping is validated. Do not enable unsupported analysis/audit as complete.
- Test malicious/sparse archives, cross-version behavior, actual backup resource use and same-snapshot REST/CLI parity. Do not commit customer backups or diagnostics containing secrets.
