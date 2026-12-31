# FortiGate Native C++ Extension Architecture

`fwmigrate.vendors.fortigate._fortigate_native` is compiled as a single C++17 CPython extension binary located at:

`src/fwmigrate/vendors/fortigate/_fortigate_native<EXT_SUFFIX>`

The extension is required for FortiGate parsing on desktop, local web, and Static Web. A single iterative C++ parser builds the compact AST. Python retains the AST interfaces and exception types. There is no Python lexical fallback.

The C++ sources are organised by responsibility under `src/fwmigrate/vendors/fortigate/native/`:

| Path | Responsibility |
| --- | --- |
| `module.cpp` | Sole CPython module registration (`PyInit__fortigate_native`) and method table |
| `common/python_ref.h` | Move-only `PyRef` RAII wrapper for owned CPython references |
| `parsing/token.h` | Logical command, parser keyword classification, and parse errors |
| `parsing/tokenizer.h` / `tokenizer.cpp` | Single scanner with one command of lookahead. Handles quotes, escapes, comments, line endings and an initial UTF-8 BOM |
| `parsing/parser.h` / `parser.cpp` | Iterative stack parser and parent association |
| `parsing/compact_ast.h` / `compact_ast.cpp` | Compact AST slice/node storage, buffer release, and memory accounting |
| `bindings/entrypoints.h` | Internal declarations for CPython-facing entry points |
| `bindings/compact_ast_bindings.cpp` | Capsule lifecycle (`fwmigrate.fortigate_ast`), lazy materialization, and `compact_*` entry points |

## Build and Packaging Contract

- `scripts/build/build_native_exts.py` is the authoritative manifest using explicit `NativeExtensionSpec(module, sources)` entries.
- Output path and import identity are derived from `spec.module`, not from `sources[0].parent`.
- All `.cpp` object basenames within one extension must remain unique.
- Transitive quoted local `#include "..."` dependencies are discovered by `_local_dependencies()` and tracked in both host build fingerprints (`build_native_exts.py`) and WASM staging/fingerprints (`build_wasm_exts.py`, `prepare_wasm.py`).
- Unresolved quoted local includes fail closed.
- The extension remains in the `core` WASM wheel group and preserves the exact eight-module manifest.

## Native Contracts

Module: `fwmigrate.vendors.fortigate._fortigate_native`
Capsule name: `fwmigrate.fortigate_ast`
Exports: `parse_fortigate_compact`, `compact_get_top_info`, `compact_get_config_info`, `compact_get_edit_info`, `compact_get_commands`, `compact_get_comments`, `compact_get_unknown_commands`, `compact_memory_usage_bytes`, `compact_release`.

Shared native kernels (`_ip_native`, `_reference_graph_native`, `_sanitize_native`, `_fast_xlsx_native`) remain outside `vendors/fortigate/native/` under their existing owners.

The scanner retains at most one logical command and preserves unfinished quoted source as unknown evidence. Arguments reference byte spans in the immutable AST source buffer where possible. Escapes, normalized newlines and joined names use owned strings. The parser associates nodes by checked IDs and releases the GIL during parsing.

The Python `parse_fortigate_config` entry point returns a `CompactFortiGateTree` with lazy views over the native AST. There is no full Python tree or materialization API. Command, unknown-command, and comment records are created on demand. Release is idempotent, and subsequent view reads raise `RuntimeError`. Records already read remain usable. Extraction drops its scoped index and evaluation cache before releasing native storage. Other consumers can use the tree as a context manager.

## Command evaluator retirement baseline

The Python reducer owns command evaluation. The Windows CPython 3.14.6
measurements below use synthetic configurations. Both reducers used the same
current parser, section index, and extraction cache, with native dispatch
disabled for the old Python reducer. Timings are medians of seven alternating
runs after one warmup, with garbage collection before each run. Python
allocation peaks were measured separately with `tracemalloc`. This comparison
isolates the reducer and does not measure the historical extraction wrapper.

| Synthetic workload | Old ms | New ms | Old peak bytes | New peak bytes |
| --- | ---: | ---: | ---: | ---: |
| 1,000 addresses | 25.45 | 24.53 | 5,014,179 | 5,014,027 |
| 1,000 repeated addresses | 49.79 | 47.51 | 8,707,310 | 8,707,286 |
| Mixed scale, two VDOMs | 241.90 | 223.22 | 38,899,225 | 38,903,457 |
| Nested DHCP, two VDOMs | 203.15 | 184.07 | 30,230,539 | 30,221,419 |

Direct probes before retirement found the native evaluator faster for a single
10,000-value group and slower for primitive operations and 1,000 repeated
updates. Production field sets were frozensets, which the native implementation
declined. The Python path handled those calls.

An additional non-interleaved application benchmark on the small edge-case
fixture measured cold intake at 2.111 ms before and 3.385 ms after. Warm intake
and export timings also increased in that run. These samples cannot isolate
the cause of the difference.

All 379 section field mappings and 10,000 deterministic randomized command
sequences matched the previous implementation. Synthetic extraction snapshots
also matched across supported paths. The Windows extension was rebuilt and
verified. WASM compilation and Chromium acceptance remain to be verified in
the configured Linux/Pyodide environment.

Use `scripts.benchmarks.benchmark_fortigate_native` for current reducer and
native parser measurements, and `scripts.benchmarks.benchmark_fortigate_extraction`
for full extraction and source inventory measurements.
