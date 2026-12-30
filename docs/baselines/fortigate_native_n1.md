# FortiGate Native C++ Refactor — N1 Inventory and Baseline

## Revision and Environment

- **Base HEAD:** `a23ad1a7476e43c24dd7ee4a06a7b3fe818964eb` (branch `main`)
- **OS / Arch:** Windows-11-10.0.26300-SP0 / AMD64
- **Python:** 3.14.7 (`.venv\Scripts\python.exe`)
- **Native ABI suffix:** `.cp314-win_amd64.pyd`
- **Compiler:** MSVC `14.52.37025` (`cl.exe` via VS 18 BuildTools `vcvars64.bat`)
- **Host build flags:** `/nologo /O2 /MD /EHsc /std:c++17 /DNDEBUG`
- **Note on unrelated workspace state:** Existing staged/untracked changes under `src/fwmigrate/vendors/palo_alto/` and `tests/vendors/palo_alto/` are left untouched.

## Source Inventory

Single monolithic translation unit prior to refactoring:

- `src/fwmigrate/vendors/fortigate/_fortigate_native.cpp` (1,686 lines)
- Compiled binary: `src/fwmigrate/vendors/fortigate/_fortigate_native.cp314-win_amd64.pyd`
- Capsule name: `fwmigrate.fortigate_ast`
- Python module name: `fwmigrate.vendors.fortigate._fortigate_native`
- CPython init symbol: `PyInit__fortigate_native`

### Exported Callables (9)

1. `parse_fortigate_config` (`METH_VARARGS`)
2. `parse_fortigate_compact` (`METH_VARARGS`)
3. `compact_get_top_info` (`METH_O`)
4. `compact_get_config_info` (`METH_VARARGS`)
5. `compact_get_edit_info` (`METH_VARARGS`)
6. `compact_get_commands` (`METH_VARARGS`)
7. `compact_memory_usage_bytes` (`METH_O`)
8. `compact_release` (`METH_O`)
9. `evaluate_commands` (`METH_VARARGS`)

### Repository References Requiring Update

- `scripts/build/build_native_exts.py` (`_EXTENSIONS`, `native_extension_sources`, `native_extension_modules`, `_extension_output_path`, `_local_dependencies`, `build_extension`)
- `scripts/build/build_wasm_exts.py` (staging local header dependencies alongside `.cpp` translation units)
- `scripts/build/prepare_wasm.py` (fingerprinting transitive local headers per group)
- `.github/workflows/build-static-web.yml` (lines 93, 216 cache key path for FortiGate native `.cpp` files)
- `tests/tooling/test_build_native_exts.py` (update manifest assertions to decouple module count from `.cpp` file count)
- `tests/tooling/test_build_wasm_exts.py` (add staging and header-dependency fingerprint tests)

## Baseline Verification

- `pytest tests/vendors/fortigate/test_parser.py tests/vendors/fortigate/test_parser_streaming.py tests/vendors/fortigate/test_compact_ast.py tests/vendors/fortigate/test_extraction_primitives.py tests/vendors/fortigate/test_extraction_baseline.py tests/vendors/fortigate/test_source_pipeline_correctness.py -q`: **118 passed**
- `python -m scripts.benchmarks.benchmark_fortigate_native --samples 7 --warmups 2 --output scripts/benchmarks/baselines/fortigate_native_n1_metrics.json`: **exit 0**
  - `parser_py_vs_full_match`: `true`
  - `parser_py_vs_compact_match`: `true` (`CompactFortiGateTree.unknown_commands` intentionally returns `[]` while preserving `has_top_level_unknown_commands`)
  - `evaluator_py_vs_native_match`: `true`

## Baseline Metrics Summary

Metrics recorded in [`scripts/benchmarks/baselines/fortigate_native_n1_metrics.json`](../../scripts/benchmarks/baselines/fortigate_native_n1_metrics.json):

| Workload | Source bytes | Compact parse median (ms) | Compact native bytes | Full parse median (ms) |
| --- | ---: | ---: | ---: | ---: |
| `mixed_scale_1000` | 396,027 | 13.2251 | 4,080,039 | 149.4679 |
| `multi_vdom_2000` | 342,168 | 8.4781 | 3,082,267 | 103.7411 |
| `quoted_long_1000` | 187,807 | 3.9436 | 1,015,559 | 29.4952 |
| `evaluate_commands_5000` | — | — | — | 3.9756 (eval median) |
