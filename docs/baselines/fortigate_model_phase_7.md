# FortiGate model acceptance

Measured on 29 December 2026 against Phase 6 commit `a909ae4`. Windows
Python 3.14 used native extensions and 3,000 synthetic addresses across three
VDOMs. Three fresh processes ran for each version in alternating order.
Extraction is the median of five runs per process.

| Median | Phase 6 | Phase 7 |
| --- | ---: | ---: |
| Cold model import | 922 ms | 900 ms |
| Extraction | 88.90 ms | 86.67 ms |
| Analysis with allocation tracing | 793 ms | 782 ms |
| Preview with allocation tracing | 1,628 ms | 1,644 ms |
| Fast export with allocation tracing | 2,747 ms | 2,627 ms |
| Peak traced Python allocations | 37.17 MB | 36.76 MB |

Measurements exclude native allocations and depend on system load. Large VPN,
VIP and DHCP deployments were not measured.

The full suite passed 3,030 tests and 21 subtests. FortiGate and conversion
suites, Ruff, compilation, architecture and documentation checks, native
verification, frontend checks, isolated desktop packaging, WASM build and
Chromium smoke passed. A clean wheel installation imported all 126 model modules.
Desktop and WASM contained all 127 model modules including the package root.

All 268 model schemas matched Phase 6. The root lost only its temporary base
and input validator. Synthetic model projections, Web previews, logical Excel
rows and selected conversion plans matched with a fixed hash seed. Reporting
parity found no semantic differences. Collection snapshots retain source text.

The public `FGConfig` package export remains as an alias for the previously
published API. Flat runtime properties and constructor adaptation were removed.
