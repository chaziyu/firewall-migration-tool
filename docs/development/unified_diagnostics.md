# Unified diagnostics and extraction reporting

Diagnostics & Coverage uses the shared report table and three views where source evidence is available.

- Extraction Coverage groups observations at the stated measurement grain.
- Source Inventory lists retained observations with their source identity and scope.
- Config Findings contains validation findings and reference evidence. A reference outside the reported scope remains informational unless validation establishes a separate issue.

FortiGate remains the layout reference. FMC archive observations, including native definitions and links, appear in Source Inventory. Typed configuration remains in its normal report section. Archived observations do not establish device applicability.

## Ownership and status

`fwmigrate.extraction.diagnostics` owns the shared status vocabulary and classification. Vendor adapters supply evidence from their existing extraction accounting. The presentation layer displays the returned status. It does not infer vendor semantics.

- `EXTRACTED` and `EXTRACTED_WITH_EXTRA` identify mapped representations, with retained additional source data in the latter case.
- `PARTIAL` indicates a meaningful mapping gap or a mixture of mapped and unmapped observations.
- `SOURCE_ONLY` identifies retained source evidence without a typed mapping. `UNSUPPORTED` indicates an observed unsupported mapping.
- `EMPTY` requires affirmative empty evidence. `UNAVAILABLE` means evidence is insufficient. `EXCLUDED` identifies an explicitly excluded item.

Verification and applicability are separate dimensions. A mapped object does not establish deployment, reference resolution or runtime state. FMC field accounting remains separate from object inventory. Legacy source and typed statuses remain available in existing exports.

## Accounting and exports

Rows carry a measurement unit and basis where known. FortiGate and Palo Alto coverage use native records, Junos uses commands, ASA uses source sections, Check Point uses records, and FMC backup coverage uses field assessments. FMC inventory distinguishes object, relationship and record observations. A row count is different from the number of occurrences represented by a row. Do not add counts across grains or use them as a vendor-wide completeness percentage.

Full Excel adds Diagnostic Coverage and Diagnostic Inventory sheets alongside the existing vendor sheets. The diagnostic sheets use the preview projections and preserve their status and source identity columns. Existing native evidence sheets retain detailed values. Fast exports retain their existing scope. CSV follows the active table's existing export scope and selected columns. Table status filters count rows, not occurrences.

## Compatibility and limitations

Older preview payloads can still display their legacy reference section. New previews move reference evidence into Config Findings. Original vendor sheet names and headers remain available. Source identifiers may be absent; source order or line identity is included where available and must be interpreted with its source path and scope.

Coverage describes what the available adapter evidence supports. It does not prove that a missing collection is empty, that a native relationship resolves, or that a setting applies to a particular device. FMC archive definitions and links may overlap typed objects and must not be counted as additional configured objects. Source-only and unsupported evidence remains available for review.
