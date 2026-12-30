# FortiGate relationships R10 acceptance

**Status: HOLD for final GO.** R10 source, native, Python, frontend and Static Web/WASM acceptance passed. The Windows packaged Desktop gate cannot run in this Linux Cloud environment. The repository-wide C7 reporting comparison also uses an outdated baseline; the FortiGate R1 semantic snapshot still matches exactly.

## Tested revision and environment

- Tested source revision: f87dc4aa2341f9638a7469d1c2735b4e4ca7bf4b.
- Environment: Linux x86_64 Cloud, Python 3.14.10, Node 24.22.3, npm 11.19.1.
- WASM/browser tools: pyodide-build 0.39.4, Pyodide 314.0.8, Wrangler 4.177.0, Playwright 1.66.1, Chromium 161.0.8219.4.
- No source-code changes were made for R10. This record and the final snapshot are the R10 artifacts.

## Acceptance results

| Gate | Result | Evidence |
|---|---|---|
| FortiGate | PASS | 581 passed, 21 subtests passed: .venv/bin/pytest tests/vendors/fortigate -q |
| Reference graph | PASS | 5 passed: .venv/bin/pytest tests/analysis/test_reference_graph.py -q |
| Conversion | PASS | 279 passed: .venv/bin/pytest tests/conversion -q |
| Full Python suite | PASS | 3,088 passed, 1 skipped, 21 subtests passed in 144.40 s: .venv/bin/pytest -q |
| Host native extensions | PASS | Existing builder produced all 8 C++ modules; verify_native_runtime.py --install-root src passed. The required graph module reports API v1, cpp17-csr-v1. |
| Architecture and inventory | PASS | Ruff, compileall, repository validation and FortiGate extraction inventory passed. Documentation audit checked 58 Markdown files and 145 local links with 0 issues. Backend audit had 0 parse errors and no FortiGate relationship-layer cycle witnesses. |
| Frontend | PASS | npm test: 411 passed; lint, typecheck and production build passed. |
| WASM wheels | PASS | Built and verified the pinned split TSF, Excel and core wheels for Pyodide 314.0.8. The core wheel includes _reference_graph_native; the split manifest is recorded in the R10 metrics artifact. |
| Static Web browser smoke | PASS | Existing browser-runtime/smoke.cjs passed on Chromium with EXPECT_WASM=1 and 12,000 synthetic addresses. It verified all 8 WASM extensions become available after their feature requests, config read, preview, conversion, Excel export, privacy boundaries, workspace round-trip and navigation. |
| Static Web security and transport | PASS | Cloudflare worker tests: 6 passed. Browser runtime transport tests: 6 passed. |
| FortiGate R1 output parity | PASS | R10 relationship snapshot is byte-identical to the R1 snapshot; both SHA-256 values are 9c3adb17e5ee709549327efe00eaaba9c6dd4d87869c9e788c286237f83b20d7. |
| General public reporting comparison | BASELINE GAP | reporting_parity.py --compare scripts/benchmarks/baselines/c7_reporting.json found semantic differences for Cisco FTD, Check Point, Palo Alto, Juniper and ASA, and the old C7 baseline has no FortiGate entry. The baseline was last recorded at d9c8fe3, before the plan's base revision. The targeted FortiGate R1 snapshot and full reporting tests pass. The unrelated general baseline was not rewritten. |
| Windows Desktop package | NOT RUN | The prescribed packaged A/B/C acceptance runs on Windows. This task environment is Linux; source tests do not prove packaged Windows compatibility. |
| Physical mobile devices | NOT RUN | No iOS or real-device environment is available here. |

The R8-to-R9 scaling measurements remain the final measured relationship performance comparison and are preserved in fortigate_relationships_r9_metrics.json. Registration improved at all 1x/2x/4x/8x scales; final Web projection stayed within +2.9%/ +0.6%/ +2.7%/ −5.9%, and end-to-end analysis plus Web projection stayed within +0.1%/ −1.3%/ −1.1%/ −1.3%. No new timing benchmark was needed after R9 because R10 made no source changes.

## Final decision

R10 evidence is recorded, but the plan's final GO checklist remains **HOLD** until packaged Windows Desktop acceptance is run on the candidate revision. The broad C7 reporting comparison also needs a current baseline or a documented comparison against the plan's supported FortiGate outputs before it can be treated as a repository-wide parity gate. No deployment was performed.

## Post-merge integration verification

The branch was merged with `main` at `cdb70652756231b2448a3848971c62194cab0916` (merge commit `39758e00526fc67a46fa2cba95f50002601c6086`). The integration tests were updated for the typed Cisco FTD field-accounting model and the new scoped FTD workflow. Verification on the merged tree passed:

- Full Python suite: 3,131 passed, 1 skipped, 21 subtests passed.
- Frontend: 407 tests passed; lint, typecheck and production build passed.
- Host native runtime: all 8 extensions built and runtime verification passed.
- Ruff, compileall, repository validation, backend structure audit and documentation audit passed; documentation audit checked 60 Markdown files and 150 local links with 0 issues.
- Static Web build: 29,137,321 bytes. Chromium smoke passed with 12,000 synthetic addresses, WASM enabled, and Cloudflare preview enabled.
- Cloudflare worker tests: 6 passed. Browser transport tests: 6 passed.

The merge did not close the Windows packaged acceptance or stale C7 reporting-baseline gaps above. Those remain the final plan's HOLD items.

## Workflow references

- [Regression workflow](../../.github/workflows/regression.yml): backend, native, frontend and Windows Desktop packaged acceptance.
- [Static Web workflow](../../.github/workflows/build-static-web.yml): split WASM build and 12,000-address browser smoke.
- [CI workflow](../../.github/workflows/ci.yml): repository validation and source compilation.

The local workflow-equivalent commands above were run against the tested revision. No hosted workflow was dispatched because the local candidate was not pushed.
