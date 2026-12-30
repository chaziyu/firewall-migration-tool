# FortiGate extraction E2 acceptance

Compared against E1 commit `1128c4a` on Windows Python 3.14 with the native
evaluator. Each process used one warm-up and five samples. Three alternating
process pairs covered all four E1 shapes.

| Shape | E1 extract ms | E2 extract ms | E1 analysis ms | E2 analysis ms |
| --- | ---: | ---: | ---: | ---: |
| Single | 26.39 | 27.22 | 47.98 | 50.65 |
| Multi-VDOM | 87.68 | 92.25 | 155.84 | 158.32 |
| Repeated | 51.43 | 52.29 | 80.24 | 79.77 |
| Mixed | 0.90 | 0.93 | 1.77 | 1.76 |

The initial multi-VDOM extraction and single analysis exceeded the 5% review
threshold. Five additional alternating pairs gave single extraction 27.04 to
27.84 ms and analysis 48.42 to 49.66 ms. Multi-VDOM extraction was 88.72 to
86.60 ms and analysis 153.69 to 151.23 ms. The repeat did not reproduce the
initial regression. Peak RSS changed by less than 1% in the initial runs.
These measurements do not establish a speed improvement.

All 379 per-path fingerprints and the combined synthetic corpus matched E1.
Native and Python snapshots matched. FortiGate, conversion and full regression
suites passed. The import-order and compilation-manifest checks passed.
The final isolated desktop production build and installer compilation passed. The backend architecture audit reported no parse errors or new FortiGate extraction cycles.
