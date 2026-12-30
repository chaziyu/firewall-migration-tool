# FortiGate Native C++ Refactor — N10 Source-Level Acceptance Record

## Summary

- **Branch:** `main` (executed directly on current branch per user request)
- **Base HEAD:** `a23ad1a7476e43c24dd7ee4a06a7b3fe818964eb`
- **Status:** Source-level refactoring complete; host compilation, runtime verification, parity checks, and FortiGate test suites pass.
- **Unrelated working-tree state:** Pre-existing staged/untracked Palo Alto extraction refactor files under `src/fwmigrate/vendors/palo_alto/` and `tests/vendors/palo_alto/` were left untouched.

## Structural Changes

1. Replaced monolithic `src/fwmigrate/vendors/fortigate/_fortigate_native.cpp` with 5 headers and 7 `.cpp` translation units under `src/fwmigrate/vendors/fortigate/native/`:
   - `module.cpp`
   - `common/python_ref.h`
   - `parsing/token.h`, `parsing/tokenizer.h`, `parsing/tokenizer.cpp`, `parsing/object_parser.cpp`, `parsing/compact_ast.h`, `parsing/compact_ast.cpp`, `parsing/compact_parser.cpp`
   - `bindings/entrypoints.h`, `bindings/compact_ast_bindings.cpp`
   - `extraction/command_evaluator.cpp`
2. Migrated `scripts/build/build_native_exts.py` to explicit `NativeExtensionSpec(module, sources)` entries, deriving output path and import identity from `spec.module`, validating unique object basenames, and failing closed on unresolved quoted local includes.
3. Updated `scripts/build/build_wasm_exts.py` (`stage_extension_sources`) and `scripts/build/prepare_wasm.py` to reuse `_local_dependencies()` for header staging and per-group header fingerprinting.
4. Updated `.github/workflows/build-static-web.yml` cache key paths from `src/fwmigrate/vendors/fortigate/_fortigate_native.cpp` to `src/fwmigrate/vendors/fortigate/native/**/*.cpp`.
5. Added architecture documentation in `docs/architecture/fortigate_native.md` and linked it from `docs/architecture/vendors/fortigate.md`.
6. Added `scripts/benchmarks/benchmark_fortigate_native.py` and N1/N9 baseline JSONs.

## Verification Results

| Check | Command | Result |
| --- | --- | --- |
| Host compile + verify | `build_native_exts.py --extension _fortigate_native --force` + `verify_native_runtime.py --install-root src` | PASS (0 errors/warnings; 8/8 modules, 9/9 FortiGate callables) |
| Build manifest & WASM staging | `pytest tests/tooling/test_build_native_exts.py tests/tooling/test_build_wasm_exts.py -m "packaging or not packaging" -q` | PASS (23 passed) |
| Native runtime & common exts | `pytest tests/infrastructure/test_native_runtime.py tests/infrastructure/test_native_common_exts.py -q` | PASS (72 passed) |
| FortiGate, conversion & architecture | `pytest tests/vendors/fortigate tests/conversion tests/architecture -q` | 948 passed, 5 failed (all 5 due to pre-existing uncommitted Palo Alto extraction refactor; 0 FortiGate failures) |
| Python compile & Ruff | `compileall` + `ruff check` on modified/added Python files | PASS |
| Native parity | `benchmark_fortigate_native` | PASS (`parser_py_vs_full_match`, `parser_py_vs_compact_match`, `evaluator_py_vs_native_match` all `true`) |
| Documentation audit | `python -m scripts.audits.audit_documentation` | Reports `../fortigate_native.md` until the new untracked file is git-tracked |

### Known Pre-Existing Failures (Unrelated to FortiGate Native Refactor)

- `tests/conversion/test_palo_alto_regressions.py::test_fortigate_sanitizes_multiline_comments_without_mutating_source` (`PANOSConfig.addresses` missing in uncommitted Palo Alto refactor)
- `tests/conversion/test_palo_alto_target_safety.py::test_explicit_panorama_target_remains_blocked_for_fortigate_migration`
- `tests/conversion/test_palo_alto_target_safety.py::test_explicit_interface_features_remain_blocked_for_migration`
- `tests/architecture/test_dependencies.py::test_decomposed_backend_packages_exist_and_respect_layer_boundaries` (missing `palo_alto/schema_registry/__init__.py`)
- `tests/architecture/test_dependencies.py::test_decomposed_module_owners_and_layout_are_preserved` (missing `palo_alto/extraction/extended/registry.py`)

## N9 Performance and Memory Comparison (N1 vs N9)

Measured on Windows 11 AMD64, Python 3.14.7, MSVC 14.52.37025, 2 warmups, 7 samples, no concurrent test load.

| Workload | N1 compact bytes | N9 compact bytes | N1 compact median (ms) | N9 compact median (ms) | N1 full median (ms) | N9 full median (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `mixed_scale_1000` | 4,080,039 | 4,080,039 | 13.2251 | 15.7554 | 149.4679 | 198.4319 |
| `multi_vdom_2000` | 3,082,267 | 3,082,267 | 8.4781 | 10.7036 | 103.7411 | 113.5727 |
| `quoted_long_1000` | 1,015,559 | 1,015,559 | 3.9436 | 4.3218 | 29.4952 | 34.2513 |
| `evaluate_commands_5000` | — | — | 3.9756 (eval) | 4.7247 (eval) | — | — |

- Memory usage (`compact_native_bytes`, `parse_full_peak_py_bytes`, `parse_compact_peak_py_bytes`) is byte-for-byte identical.
- **Finding:** Separating the single anonymous-namespace translation unit into 7 TUs without cross-TU inlining (`/GL` + `/LTCG`) or header-inlined hot helpers (`CompactAST::MakeSlice`, `CompactAST::View`) introduced measurable median timing overhead (+9.6% to +32.8%). Per the plan, structural refactoring is kept separate from performance optimization; inlining hot slice helpers or evaluating `/LTCG` is left as a dedicated follow-up.

## Out of Scope (Maintainer-Owned)

- Packaged EXE acceptance and Static Web / WASM cross-build and browser acceptance were not executed and remain outside this source-level handoff.
