# FortiGate Application Layer Refactoring — A10 Source-Level Acceptance

- **Branch:** `refactor/fortigate-application`
- **Base commit (Reporting P10):** `f568f25a9f01754be874a99fe0e4adeae16a6573`
- **Platform acceptance:** EXE, Static Web, browser/WASM acceptance, and deployment are maintainer-owned and excluded from this source-level acceptance record.

## Commits Delivered (A1–A9)

1. `2c09259` — `test(fortigate): capture application layer A1 baseline`
2. `b76317d` — `refactor(application): extract pure vendor detection from source intake`
3. `245d7cf` — `refactor(application): unify reporter invocation and estimation timing in intake`
4. `9211a2b` — `test(application): verify session provenance isolation, TTL, and loader failure`
5. `4594f8c` — `refactor(application): delegate FortiGate deferred section counts to reporter`
6. `7a646f4` — `refactor(fortigate): move FortiGate object evidence ownership out of application layer`
7. `2626009` — `test(application): verify FortiGate Excel artifact handoff and partial guard`
8. `3d123c5` — `test(fortigate): record A8 benchmark comparison and snapshot parity`
9. `a9f5b33` — `docs(fortigate): align application architecture ledger and remove unused import`

## Verification Results

| Check | Result |
|---|---|
| `pytest tests/vendors/fortigate -q` | **633 passed, 21 subtests passed, 1 failed** (only `test_compilation_targets_resolve`, failing on pre-existing `fwmigrate.vendors.palo_alto.model.common.scope` import) |
| `pytest tests/application tests/infrastructure tests/source_reporting tests/architecture -q` | **185 passed, 2 failed** (both in `tests/architecture/test_dependencies.py` checking `palo_alto/schema_registry` and `palo_alto/extraction/extended/registry.py`) |
| `ruff check` on all touched modules/tests/benchmark | **All checks passed** |
| `compileall -q` on all touched modules/benchmark | **Exit code 0** |
| A8 vs A1 stage counts (9 synthetic fixtures) | **Exact match** (`cold`: 1/1/1/1; `warm_reuse_delta`: 0/0/0/0) |
| A8 vs A1 snapshot semantic parity (9 synthetic fixtures) | **Exact match** on all digests, counts, row hashes, and filenames (only `.xlsx` zip metadata bytes vary by 1–5 bytes) |

## Pre-Existing Environmental Finding (Unrelated to FortiGate Application Layer)

All failures observed during A2, A7, and A10 stem from the pre-existing `src/fwmigrate/vendors/palo_alto/` working-state mismatch relative to `refactor/fortigate-reporting` (`ModuleNotFoundError: No module named 'fwmigrate.vendors.palo_alto.model.common.scope'`, missing `palo_alto/schema_registry/__init__.py` and `palo_alto/extraction/extended/registry.py`). Specifically:
- `tests/web/test_source_reporting_security.py`: 2 Palo Alto route tests failed (500); 9 non-PAN-OS tests passed.
- `tests/conversion/test_unified_conversion_engine.py`: 1 Palo Alto-to-FortiGate route test failed (500); 33 passed.
- `tests/vendors/fortigate/test_extraction_domains.py::test_compilation_targets_resolve`: failed importing `palo_alto.source_accounting`.
- `tests/architecture/test_dependencies.py`: 2 assertions for Palo Alto packages failed.

No FortiGate, application, cache/session, reporting, Excel export, or application-boundary test failed.
