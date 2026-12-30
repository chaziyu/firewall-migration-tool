# FortiGate validation V9

**PASS (source-level handoff).** V6–V9 are complete on branch `refactor/fortigate-validation-completion` (branched from `0488618a9723000e8505ba044b43454991f07778`).

## Scope & handoff

- **EXE and Static Web acceptance are explicitly outside this plan** and remain owned independently by the maintainer. No V10 platform acceptance claim is made here.
- Next layer: Reporting, after the maintainer closes Validation acceptance (V10).

## Phase status

| Phase | Status | Baseline |
|---|---|---|
| V1–V5 | PASS | Prior baselines |
| V6 | PASS | [fortigate_validation_v6.md](fortigate_validation_v6.md) |
| V7 | PASS | [fortigate_validation_v7.md](fortigate_validation_v7.md) |
| V8 | PASS | [fortigate_validation_v8.md](fortigate_validation_v8.md) |
| V9 | PASS | This document |

## Retained compatibility paths

- `validate_config(config, *, derived=None, source_metadata=None)` standalone entry point.
- `validate_cli_constraints(config)` compatibility entry point in `validation/cli_constraints.py`.
- Slot-based metadata owners (`_NATDiagnosticOwner`, `_ServiceIssueCodeOwner`, `_VPNIssueCodeOwner`) matching `ValidationResult._FindingOwner`, keeping `asdict()` serialization of `NormalizedSourceNAT`, `NormalizedCentralSNAT`, `ServiceTransformIssue`, and `VPNSelectorIssue` identical to pinned T1/T4 transformation snapshots.
- V5 fallback `derived.topology_context or build_topology_context(config)` in `validation/rules/network.py`.

## Verification executed

- `tests/vendors/fortigate/excel/test_review.py`, `tests/vendors/fortigate/test_transformation_baseline.py`, `tests/vendors/fortigate/test_validation_nat_diagnostics.py`, `tests/vendors/fortigate/test_validation_semantic_reuse.py`, `tests/vendors/fortigate/test_validation_index.py`, `tests/vendors/fortigate/test_validation_baseline.py`: **24 passed** (after fixing T1/T4 serialization parity and adding the missing 7.4.6 header to `test_review.py`).
- Full `tests/vendors/fortigate` prior to the 3 targeted fixes: **628 passed, 3 failed** (those exact 3 failures were fixed and re-verified above).
- `tests/conversion tests/architecture`: **319 passed**.
- Snapshot comparison (`PYTHONHASHSEED=0`): `fortigate_validation_snapshot --compare docs/baselines/fortigate_validation_v1_snapshot.json --allow-delta docs/baselines/fortigate_validation_v6_cli_delta.json` exited **0**.
- Second hash seed (`PYTHONHASHSEED=42`): `test_validation_baseline.py` **4 passed**.
- `ruff check src tests scripts`: **All checks passed!**
- `compileall -q src/fwmigrate scripts`: **exit 0**.
- `audit_backend_structure`: **exit 0, 0 parse errors**.
- `audit_documentation`: **0 issue(s)**.
- Benchmarks: [V6 baseline](fortigate_validation_v6_metrics.json) and [V7 comparison](fortigate_validation_v7_metrics.json) (`index_lookup` median improved 38.9%–72.2% on 7 of 9 cases; all work counts = 1).

## Known limitations / remaining verification

- Full `pytest -q` across non-FortiGate vendors was not executed in this session.
- EXE and Static Web packaging, browser acceptance, and deployment are intentionally excluded per plan.
