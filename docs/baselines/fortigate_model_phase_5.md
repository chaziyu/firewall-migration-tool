# FortiGate domain aggregate baseline

Measured on 29 December 2026 against Phase 4 commit `983b01f`. Windows
Python 3.14 used native extensions and 3,000 synthetic addresses across three
VDOMs. Three fresh processes ran for each version in alternating order.
Extraction is the median of five runs per process.

| Median | Phase 4 | Phase 5 |
| --- | ---: | ---: |
| Cold model import | 914 ms | 898 ms |
| Extraction | 85.47 ms | 87.75 ms |
| Analysis with allocation tracing | 791 ms | 790 ms |
| Preview with allocation tracing | 1,634 ms | 1,639 ms |
| Fast export with allocation tracing | 2,672 ms | 2,747 ms |
| Peak traced Python allocations | 36.68 MB | 36.73 MB |

Measurements exclude native allocations and depend on system load. Large VPN,
VIP and DHCP deployments were not measured.

The 162 source collection schemas and 253 leaf contracts matched Phase 4.
Synthetic extracted models matched after flattening for comparison. Full and
deferred previews, logical Excel workbooks and selected conversion plans
matched on the mixed-family fixture. The full suite passed 3,024 tests and
21 subtests. Native verification, frontend checks, isolated desktop production
packaging, WASM build and Chromium smoke passed. All 128 model modules were
present in both desktop and static-web artifacts.

Collection snapshots retain vendor source text and reconstruct the model on
import. No persisted model schema or cache version changed.
