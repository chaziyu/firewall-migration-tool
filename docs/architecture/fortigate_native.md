# FortiGate Native C++ Extension Architecture

`fwmigrate.vendors.fortigate._fortigate_native` is compiled as a single C++17 CPython extension binary located at:

`src/fwmigrate/vendors/fortigate/_fortigate_native<EXT_SUFFIX>`

The C++ sources are organised by responsibility under `src/fwmigrate/vendors/fortigate/native/`:

| Path | Responsibility |
| --- | --- |
| `module.cpp` | Sole CPython module registration (`PyInit__fortigate_native`) and 9-callable method table |
| `common/python_ref.h` | Move-only `PyRef` RAII wrapper for owned CPython references |
| `parsing/token.h` | `TokType`, `TokTypeName`, `NativeToken`, and `ParseException` contracts |
| `parsing/tokenizer.h` / `tokenizer.cpp` | Pure C++ CLI tokenizer (never calls Python C API while GIL is released) |
| `parsing/object_parser.cpp` | Full Python-object AST parser and `parse_fortigate_config` entry point |
| `parsing/compact_ast.h` / `compact_ast.cpp` | Compact AST slice/node storage, buffer release, and memory accounting |
| `parsing/compact_parser.cpp` | Compact grammar implementation populating `CompactAST` |
| `bindings/entrypoints.h` | Internal declarations for CPython-facing entry points |
| `bindings/compact_ast_bindings.cpp` | Capsule lifecycle (`fwmigrate.fortigate_ast`), lazy materialization, and `compact_*` entry points |
| `extraction/command_evaluator.cpp` | Ordered `set`/`unset`/`append` command reduction and `evaluate_commands` entry point |

## Build and Packaging Contract

- `scripts/build/build_native_exts.py` is the authoritative manifest using explicit `NativeExtensionSpec(module, sources)` entries.
- Output path and import identity are derived from `spec.module`, not from `sources[0].parent`.
- All `.cpp` object basenames within one extension must remain unique.
- Transitive quoted local `#include "..."` dependencies are discovered by `_local_dependencies()` and tracked in both host build fingerprints (`build_native_exts.py`) and WASM staging/fingerprints (`build_wasm_exts.py`, `prepare_wasm.py`).
- Unresolved quoted local includes fail closed.
- The extension remains in the `core` WASM wheel group and preserves the exact eight-module manifest.

## Public Native Contracts (Unchanged)

Module: `fwmigrate.vendors.fortigate._fortigate_native`
Capsule name: `fwmigrate.fortigate_ast`
Exports: `parse_fortigate_config`, `parse_fortigate_compact`, `compact_get_top_info`, `compact_get_config_info`, `compact_get_edit_info`, `compact_get_commands`, `compact_memory_usage_bytes`, `compact_release`, `evaluate_commands`.

Shared native kernels (`_ip_native`, `_reference_graph_native`, `_sanitize_native`, `_fast_xlsx_native`) remain outside `vendors/fortigate/native/` under their existing owners.
