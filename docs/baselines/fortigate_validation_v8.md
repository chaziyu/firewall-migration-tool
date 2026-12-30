# FortiGate validation V8

**PASS.** Consumer alignment audit confirms all FortiGate validation consumers share the retained `ValidationResult` and `ValidationIssueIndex` without redundant validation or transform calls.

## Consumer audit ledger

### Canonical consumers
- `src/fwmigrate/vendors/fortigate/source_report.py`: runs `build_derived_views` once, then `validate_config(extracted.config, derived=derived, source_metadata=extracted.source_metadata)` once, retaining `ValidationResult`.
- `src/fwmigrate/vendors/fortigate/web_report/builder.py`: builds one `ValidationIssueIndex(validation)` per report projection and passes it to all section builders.
- `src/fwmigrate/vendors/fortigate/web_report/shared.py`: delegates issue lookup to `issue_index.issues_for(vdom, names, domains)`.
- `src/fwmigrate/vendors/fortigate/web_report/{network,objects,policies,sections,system,vpn}.py`: consume the passed `issue_index`.
- `src/fwmigrate/vendors/fortigate/export/excel.py`: `_ExcelContext` builds one `ValidationIssueIndex(validation)` and exposes `issues_for(...)`.
- `src/fwmigrate/vendors/fortigate/export/excel_common.py`: delegates to `context.issues_for(...)`.
- `src/fwmigrate/vendors/fortigate/export/excel_rows/shared.py`: iterates `context.validation.issues` for summary/detail export.

### Legitimate standalone / fallback entry points
- `src/fwmigrate/vendors/fortigate/validation/context.py`: calls `build_derived_views` only when standalone `validate_config(config)` is called without prebuilt `derived`.
- `src/fwmigrate/vendors/fortigate/export/excel.py`: calls `build_derived_views` only when `derived` is not supplied by the caller.
- `src/fwmigrate/vendors/fortigate/derived.py`: sole production caller of `transform_services`, `transform_nat`, and `normalize_vpn_phase2`.

### Independent target conversion logic (unchanged)
- `src/fwmigrate/conversion/fortigate_to_palo_alto/target/validation.py`
- `src/fwmigrate/conversion/fortigate_to_palo_alto/validation.py`
- `src/fwmigrate/conversion/fortigate_to_palo_alto/capabilities.py`
- `src/fwmigrate/conversion/fortigate_to_palo_alto/planning/schedules.py`
- `src/fwmigrate/conversion/fortigate_to_palo_alto/rendering/renderer.py`

### Unrelated vendors (out of scope, untouched)
- `src/fwmigrate/vendors/checkpoint/`
- `src/fwmigrate/vendors/palo_alto/`
- `src/fwmigrate/application/source/cisco_ftd/fmc/backup/acceptance.py`

## Parity verification

- No duplicated transform or validation calls found in `src/fwmigrate/vendors/fortigate`, `src/fwmigrate/application`, or `src/fwmigrate/conversion`.
- Public `ValidationIssue` fields, ordering, Web report projections, Excel columns, and conversion safety decisions remain unchanged (pinned to V1 snapshot with only the approved V6 CLI delta).

