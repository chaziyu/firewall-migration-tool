# FortiGate validation

## Current boundary

`FortiGateSourceReporter.analyze_source` extracts once, builds `DerivedViews` once, then calls `validate_config` once with those views. A standalone `validate_config(config)` builds the views itself. Validation reads source and derived evidence and returns ordered findings. It does not repair source state or establish live reachability.

`validation/registry.py` owns the fixed rule sequence. `context.py` prepares the analysis-local inputs. `validator.py` owns internal and legacy display deduplication. Domain rules live in `validation/rules/`. `models.py` defines typed findings and the public issue and result. `index.py` indexes findings for Web and Excel projections. The V1 inventory records the original constructor sites, conditions, evidence owners and representative tests.

The CLI checks certify bounds only for source version 7.4.6. Their evidence is recorded in the [FortiOS reference](../references/vendor/fortigate.md). Other or unknown versions have no certified bound finding. The focused V6 delta records the resulting output change.

## Evidence and consumers

- Source rules inspect interface settings, policy selectors, remote-access settings and typed source inventory. `raw_extra` retains malformed primitive evidence.
- Reference rules project duplicate, administrator and broken-reference evidence from the relationship layer.
- Topology rules project interface, managed-switch and VPN findings. FortiLink checks inspect `classify_source_field` before inferring the FortiOS 7.2 omitted `fortilink-split-interface` aggregate default, refusing to infer over explicit `unset`, malformed `raw_extra`, partial backups, or other releases.
- NAT rules classify severity, formatting, and runtime suppression exclusively by `NATDiagnosticCode` from the single authoritative `diagnostics` collection on `NormalizedSourceNAT` (with `.issues` as a read-only projection).
- Service and VPN selector rules consume typed upstream `code` fields from `ServiceTransformIssue` and `VPNSelectorIssue` directly into `ValidationEvidence.upstream_code`. Missing optional codes remain `None`.
- VIP checks inspect configured backends directly.
- `ValidationResult` computes `has_errors`, `error_count`, and `warning_count` via generator expressions without allocating filtered lists. `ValidationIssueIndex.issues_for` uses position-ordered fast paths for empty-name, single-name, and single-name/single-domain lookups.
- The source result retains validation for Web preview and detail, Excel fast/full and analysis. Conversion has separate target checks and planning decisions.
- Session restoration reloads sealed source through the analysis loader. Runtime indexes follow analysis ownership.
- `validate_cli_constraints` is retained as a standalone compatibility entry point.

## Verification

Run `python -m scripts.benchmarks.fortigate_validation_snapshot --compare docs/baselines/fortigate_validation_v1_snapshot.json --allow-delta docs/baselines/fortigate_validation_v6_cli_delta.json` with `PYTHONHASHSEED=0`. Use `--inventory --output <file>` to inspect the current constructor inventory. Historical V1 inventory remains pinned to the original implementation.

Run `python -m scripts.benchmarks.benchmark_fortigate_validation --output <file>`. The default uses two captures, two warmups and seven samples. Use `--fixtures` to select cases and `--compare <baseline>` for median differences. The first analysis is measured separately from repeated analysis. The benchmark records Python heap peaks and process RSS where available.

Phase baselines: [V6](../baselines/fortigate_validation_v6.md), [V7](../baselines/fortigate_validation_v7.md), [V8](../baselines/fortigate_validation_v8.md), [V9](../baselines/fortigate_validation_v9.md).
