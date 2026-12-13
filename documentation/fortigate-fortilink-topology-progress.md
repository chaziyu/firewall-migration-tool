# FortiGate FortiLink and Interface Topology Implementation Progress

Branch: `codex/fortigate-fortilink-topology`  
Base: `origin/main` commit `f1f3d38142ad7c97b5309e3c4ae7c8d94dc49bd7` (fetched 2026-12-13 Asia/Kuala_Lumpur)  
Source config version: FortiOS 7.2.9, FG6H0E. The supplied file remains external to this repository.

## Phase status

- Phase 0 Audit and baseline: complete. Kept the original Juniper worktree unchanged and used an isolated worktree for this branch.
- Phase 1 Topology Web, CSV and Excel: complete. Exposes explicit and transitive membership, relationship type, physical ancestry, source parent, VDOM, and stable source identity.
- Phase 2 Typed FortiLink and LACP: complete. Added typed fields and extraction for interface, FortiLink settings, managed switch port, and software-switch configuration.
- Phase 3 Version-aware split validation: complete. Applies only to explicitly enabled FortiLink aggregate split interfaces with supported version metadata; missing or ambiguous configured members are findings.
- Phase 4 Switch ancestry: complete. Preserves aggregate, VLAN, hardware switch, and software switch edges as separate configured relationships.
- Phase 5 Managed FortiSwitch relationships: complete. Adds scoped switch-port evidence and FortiLink settings output; does not infer runtime links or MCLAG from names or membership.
- Phase 6 Migration safety: complete. FortiLink-enabled interfaces require manual review; ordinary aggregate planning continues through existing approval and dependency checks using typed LACP mode.
- Phase 7 Regression, performance, and documentation: complete. The scaling benchmark now covers 0/1/10/25/50/100/250 configured managed switches. Latest validation and any remaining limitations are recorded below.

## Supplied-source comparison

- The topology CSV has 88 data rows. Its `fortilink` down status and missing-member warning do not provide an explicit member list or establish operational connectivity.
- Sanitized in-memory parsing of the FortiOS 7.2.9 backup found 65 interfaces, 1 configured `members` list, 2 aggregate-typed interfaces, and 1 explicit FortiLink flag. No hardware-switch, software-switch, managed-switch, or FortiLink-settings sections were present. One split-setting-unknown finding was reported.
- Baseline and implementation inventory both report 8,718 source records across 197 paths, 8,198 typed records, 6,752 typed records with additional settings, 467 source-only records, 53 empty sections, and 0 model gaps. The typed FortiLink field previously appeared under `raw_extra`; its explicit value is now typed.
- No supplied source file, raw configuration value, or customer export was copied into the repository.

## Validation

- Focused FortiGate topology, Web, Excel, coverage, parser parity, and FortiGate-to-PAN-OS tests: 179 passed; 15 subtests passed.
- Focused managed-switch relationship and interface topology tests: 19 passed, including VLAN target identities, trunk forward/reverse dependency edges, missing/conflicting/nonphysical membership, duplicate local MCLAG trunk ambiguity, incomplete/conflicting ISL peer evidence, duplicate interface ambiguity, and VDOM/FortiLink scope cases.
- Full Python suite (`python -m pytest -q`): 1,645 passed, 1 skipped, 21 subtests passed. Compatibility planner tests use older minimal derived-view fixtures; the planner now treats the newly added optional managed-switch topology as absent for those fixtures while preserving issue propagation for real derived views.
- Python compile check (`uv run python -m compileall -q src tests scripts`): passed.
- Ruff (`uv run ruff check src tests scripts`): passed.
- Frontend tests (`npm test`): 171 passed.
- Frontend lint (`npm run lint`): passed.
- Frontend production build (`npm run build`): passed.
- Final feature-branch validation: Ruff passed; Python compileall passed; `git diff --check` passed; current `origin/main` remains the feature branch base (`f1f3d38142ad7c97b5309e3c4ae7c8d94dc49bd7`).
- Native extension build completed for all six extension modules before parity checks. FortiGate parser parity tests passed.
- The first full runs exposed stale test expectations for the intended raw `Name`/separate `Display Name` contract and two new report tabs. Those assertions were corrected to check header semantics and the new tabs; the reruns above pass.
- The full regression run also exposed two legacy planner fixtures without the expanded derived-view type. The planner was updated to consume managed-switch findings when present and retain compatibility when the optional view is absent. The focused compatibility tests and complete suite passed after that fix.

## Performance

Measured sequentially with `scripts/benchmark_excel_exports.py`, identical synthetic FortiGate `wrapped` workload, scale 1, 2 warmups, 7 measured runs, memory enabled, native parser available. Input: 2,714,229 bytes and 4,104 source objects. Runs are isolated child processes. Times are medians; p95 is also shown as a spread indicator.

| Profile | Baseline median / p95 | After median / p95 | Baseline peak RSS | After peak RSS | Output change |
|---|---:|---:|---:|---:|---|
| Fast | 0.497 / 0.691 s | 0.490 / 0.500 s | 140.3 MiB | 140.3 MiB | 13 sheets; 348,212 to 348,469 bytes |
| Full | 0.794 / 0.811 s | 0.772 / 0.807 s | 146.9 MiB | 146.4 MiB | 135 to 137 sheets; 2,071,919 to 2,075,674 bytes |

An earlier matched run measured Fast at 0.506 s baseline / 0.512 s after and Full at 0.837 s / 1.026 s, with a 1.245 s after p95 for Full. Results vary across sequential runs, especially Full Excel. No performance improvement is claimed. The reverse-order medians are close and peak RSS is comparable. The added Full sheets account for the output-size change. This synthetic benchmark does not establish real-device performance.

Additional matched topology/report benchmark: identical sanitized 4,529-byte synthetic fixture with two managed switches, two warmups and seven measured in-process runs on baseline `origin/main` and the implementation. Baseline vs implementation median analysis (parse, extraction, derived topology) was 3.021 ms vs 2.562 ms; validation plus Web preview was 2.287 ms vs 3.084 ms. The new managed-switch relationship resolver measured 0.558 ms median (0.515–0.577 ms) on the implementation. This small synthetic workload has noticeable timing noise; no performance improvement is claimed. The Web preview increase is recorded rather than hidden.

### Managed-switch scale benchmark

`scripts/benchmark_fortigate_topology_scaling.py` compares the same generated FortiGate configuration on `origin/main` and the feature branch, in separate processes, with native mode disabled for both, two warmups, and five measured runs for each size. The fixture has four VDOMs, eight physical ports and two trunks per managed switch, eight VLAN interfaces per VDOM, three VLAN references per port, paired configured MCLAG trunks, and explicit ISL peer metadata. The raw measurements and stage deltas are in [fortigate-topology-benchmark-results.json](fortigate-topology-benchmark-results.json).

The 250-switch case contains 2,500 ports and 10,998 relationship edges. Candidate vs baseline medians were 5.875 s vs 1.257 s end-to-end, 0.770 s vs 0.240 s Web preview, 1.303 s vs 0.047 s Fast Excel, and 2.173 s vs 0.485 s Full Excel. Peak process RSS was 218.9 MiB vs 132.7 MiB; serialized Web preview was 15.45 MB vs 4.61 MB. Candidate overhead rises with topology size, especially for report generation and export, which now include managed-switch relationship rows and edge details. The empty-switch case was 0.178 s candidate vs 0.234 s baseline. These are synthetic single-host measurements; they show a material large-topology cost and do not support a general performance-improvement claim. The benchmark is retained as a regression baseline for future profiling.

## Boundaries and remaining uncertainty

- No appliance was accessed; configuration correctness against live hardware and runtime link, cable, peer, LLDP, authorization, or MCLAG state remains unverified.
- Model-specific port inventory and undocumented defaults remain unknown. FortiLink over VXLAN or remote Layer 3 is preserved as source evidence and does not create inferred physical topology.
- The supplied backup contains no switch-controller sections, so those paths are covered by sanitized synthetic tests, not by the supplied configuration.
- No push, merge, release, or live-device change was performed.
