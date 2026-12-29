# FortiGate model naming baseline

Measured on 29 December 2026 against Phase 2 commit `023bcf0`. The Windows
Python 3.14 environment used native extensions and 3,000 synthetic addresses
across three VDOMs. Three fresh processes were run for each version in
alternating order. Extraction is the median of five runs per process.

| Median | Phase 2 | Phase 3 |
| --- | ---: | ---: |
| Cold model import | 849 ms | 860 ms |
| Extraction | 84.1 ms | 85.0 ms |
| Analysis with allocation tracing | 785 ms | 779 ms |
| Preview with allocation tracing | 1,919 ms | 1,650 ms |
| Fast export with allocation tracing | 2,649 ms | 2,619 ms |
| Peak traced Python allocations | 40.05 MB | 36.72 MB |

These local measurements exclude native allocations and depend on system load.
No customer backup or live device was measured.

The 254 model contracts matched after applying the documented renames.
Synthetic source projections matched under the legacy field names. Reporting
parity matched all surfaces except the expected internal configuration digest.
The full Python suite, native verification, frontend checks, isolated desktop
packaging, WASM build and Chromium acceptance passed. All model modules were
present in the desktop and static-web artifacts.
