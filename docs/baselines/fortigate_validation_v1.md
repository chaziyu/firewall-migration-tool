# FortiGate validation V1 baseline

## Source and scope

- T12 delivery commit `a7cc1b22bbe24b85c19d51459438fc0be0998827` is present in the checkout. T12 records original source `e647ee75a4c040734a985f5352243c2665a6aee0`, which is not an object in this checkout.
- Baseline HEAD is `259439c2b1ce8f7291c84e3fe1128df4d29e1ee8`. The validation and transformation source matches the T12 delivery commit.
- The working tree contains unrelated changes. These were preserved. The snapshot uses repository synthetic fixtures and synthetic edge inputs only.
- [Inventory](fortigate_validation_v1_inventory.json), [public snapshot](fortigate_validation_v1_snapshot.json) and [metrics](fortigate_validation_v1_metrics.json) retain the V1 evidence.
- Python 3.14.7 on Windows x64. Node 26.15.1 and npm 11.21.3 are installed. The repository pins Node 24.22.1. The T12 record pins Pyodide 314.0.8. Native extensions were built using `scripts/build/build_native_exts.py`.

## Findings

The inventory covers 27 issue constructor sites. Helper calls, suppression and deduplication are documented in the architecture guide and source inventory. The validator builds a typed inventory and identity index once per analysis. The normal path builds references, topology, relationships and transformations once. The metrics record observed call counts.

The Windows R1 snapshot comparison initially failed only on native graph memory estimates. The C++ estimate uses ABI-dependent `sizeof` and container capacities. The comparison now checks all semantic fields and verifies a positive estimate separately. Historical R1/R10 snapshots remain unchanged.

The C7 reporting baseline is stale. A controlled capture on clean HEAD `259439c` and the working tree produced identical semantic results for all six vendors. The old C7 differs for Cisco FTD, Check Point, Palo Alto, Juniper and ASA and has no FortiGate entry. These differences predate validation changes. No C7 baseline was rewritten.

## Reproduction

Set `PYTHONHASHSEED=0`. Run the snapshot comparison and benchmark commands in the [architecture guide](../architecture/fortigate_validation.md). The final V1 metrics were captured after the desktop build and acceptance run stopped. Repeat under equivalent load for performance decisions.

The FortiGate rerun passed 607 tests and 21 subtests. A subsequent focused baseline run passed 4 tests, including source immutability. Snapshot comparisons passed with hash seeds 0 and 1 and with native parsing disabled. Ruff, compileall, the documentation audit and native runtime verification passed.

The isolated Windows production build and WebView2 check passed. The packaged A/B/C test was cancelled at the maintainer's request during controlled interruption. Earlier outcomes included signed B health and signature/tamper rejection. Rollback and remaining outcomes were not verified. The disposable installation, state and processes were cleaned up.

## Gate

V1 source, snapshot, inventory and metrics gates passed. The maintainer explicitly approved an exception for this refactor to the inherited R10 Windows packaged acceptance gate. The exception permits V2 to begin. It does not establish Windows acceptance or waive the separate V10 final acceptance gate. T12 recorded GO with its earlier Windows waiver. The C7 gap is covered by the controlled comparison above.
