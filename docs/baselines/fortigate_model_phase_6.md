# FortiGate domain consumer baseline

Measured on 29 December 2026 against Phase 5 commit `324210a`. Windows
Python 3.14 used native extensions and 3,000 synthetic addresses across three
VDOMs. Three fresh processes ran for each version in alternating order.
Extraction is the median of five runs per process.

| Median | Phase 5 | Phase 6 |
| --- | ---: | ---: |
| Cold model import | 914 ms | 903 ms |
| Extraction | 86.59 ms | 86.09 ms |
| Analysis with allocation tracing | 795 ms | 806 ms |
| Preview with allocation tracing | 1,653 ms | 1,649 ms |
| Fast export with allocation tracing | 2,687 ms | 2,732 ms |
| Peak traced Python allocations | 36.74 MB | 36.76 MB |

Measurements exclude native allocations and depend on system load. Large VPN,
VIP and DHCP deployments were not measured.

The full suite passed 3,031 tests and 21 subtests. With the temporary flat
accessors disabled, 3,026 tests and 21 subtests passed. FortiGate and conversion
suites, native verification, frontend checks, isolated desktop production
packaging, WASM build and Chromium smoke passed. All 128 model modules were
present in the desktop and static-web artifacts.

Synthetic extracted model projections matched Phase 5. Full and deferred Web
previews, logical Excel output and selected conversion plans matched. The
reporting parity comparison found no semantic differences. Snapshots continue
to retain source text and reconstruct the model on import.
