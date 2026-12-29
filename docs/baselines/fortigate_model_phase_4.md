# FortiGate address-family baseline

Measured on 29 December 2026 against Phase 3 commit `086b031`. The Windows
Python 3.14 environment used native extensions and 3,000 synthetic addresses
across three VDOMs. Three fresh processes ran for each version in alternating
order. Extraction is the median of five runs per process.

| Median | Phase 3 | Phase 4 |
| --- | ---: | ---: |
| Cold model import | 919 ms | 909 ms |
| Extraction | 90.7 ms | 90.1 ms |
| Analysis with allocation tracing | 781 ms | 806 ms |
| Preview with allocation tracing | 1,707 ms | 1,679 ms |
| Fast export with allocation tracing | 2,683 ms | 2,815 ms |
| Peak traced Python allocations | 36.68 MB | 36.68 MB |

Measurements exclude native allocations and depend on system load. The workload
does not represent a large VIP or DHCP deployment.

Synthetic source models matched after splitting the four canonical collections
for comparison. Full and deferred previews, logical Excel workbooks and
selected conversion plans matched on the mixed-family fixture. The full suite,
native build and verification, frontend checks, isolated desktop packaging,
WASM build and Chromium acceptance passed. All 112 model modules were present
in the desktop and static-web artifacts.
