# Cisco FTD model refactor — Phase A

## Status: Phase A CI and synthetic baseline gate accepted

- Original production baseline: `37c0196c8d820de2dc06145935e33befacd7810c` (rebased PR #234).
- The existing lightweight CI run [52639842764](https://github.com/chaziyu/firewall-migration-tool/actions/runs/52639842764) passed compile and repository-format validation only. It does not establish targeted test or reporting parity.
- This change adds synthetic baseline tooling, not production model changes. The new phase gate checks the actual PR head, using the configured Python 3.14 and native build.
- Prior `reporting_parity.py` measures an FMC REST bundle but does not cover all four Cisco FTD input planes. Its canonical value and workbook projection are reused by the dedicated capture.

The Phase A regression and four-plane capture passed on commit `0128f1af10bc60bb4fbccacf96ec021c1331d303` in [FTD model phase gate run 52643846669](https://github.com/chaziyu/firewall-migration-tool/actions/runs/52643846669). The regular [CI run](https://github.com/chaziyu/firewall-migration-tool/actions/runs/52643846697) and [static web build](https://github.com/chaziyu/firewall-migration-tool/actions/runs/52643846649) also passed. The phase gate used Python 3.14.11 with native modules enabled. It passed 311 Cisco FTD/collection tests, 23 application/web tests and 137 FortiGate/reporting tests, plus compilation, Ruff, architecture and documentation checks.

The first gate run failed during test collection because `test_snapshot_objects.py` still imported the pre-move module. The test now imports `backup.snapshot.objects`; the rerun passed. All four baseline captures reported `repeat_stable: true` and these semantic digests:

| Plane | Semantic digest |
| --- | --- |
| REST | `2632f78813cb36fe7ea62edaab37070e5ddeab2e070976de6df04cabd852fc6a` |
| TAR | `63296c8f32cd3b37b86675a3a305fc51bea710e2675a41d413cd773b294a189d` |
| FDM | `04a676d9ba67c0d3510a53f8f1a3bd1d00ef4c3d90c96977a32bc40c5596b4f3` |
| CLI | `8b320e0b79d4f8f3b774533b64822dca2cc098404eaa3ca2fe9ed828aa37cec5` |

The durable comparison gate passed on commit `c5aeb14ab50dd3d5bed2f64f53ee799075818b30` in [run 52645960626](https://github.com/chaziyu/firewall-migration-tool/actions/runs/52645960626). All four planes remained repeat-stable and reported `changed: []` against the stored snapshots under the pinned environment. The complete JSON, JUnit, environment and architecture evidence is retained on the phase gate run. GitHub limits artifact retention to 10 days, so the four semantic JSON files are also checked in under `docs/baselines/cisco_ftd_phase_a/`, with the exact third-party package constraints under `scripts/benchmarks/baselines/cisco_ftd_phase_a_constraints.txt`. The workflow pins Python 3.14.11 and rejects Python, OS/architecture/libc, native-mode, hash-seed or package-version mismatches. It records the full host platform and kernel as diagnostics, since GitHub-hosted kernel releases can change without a workflow or dependency change. These values are the baseline for subsequent compatible-runtime comparisons; they do not claim parity with the pre-refactor commit. The C7 cross-vendor reporting comparison remains diagnostic and reports differences for Cisco FTD, Check Point, Palo Alto, Juniper SRX and Cisco ASA, with FortiGate absent from that older baseline.

## Workloads and evidence

| Plane | Fixture |
| --- | --- |
| REST | Existing synthetic FMC reporting fixture, explicit resolved and missing network reference |
| TAR | Nested archive, two device revisions, SQLite deployment, manifest-matched VMS snapshot, selected CLI member, unresolved selector, unknown record and 1,200 URL values per revision |
| FDM | Synthetic REST bundle with explicit domain and network object |
| CLI | Synthetic interfaces, address and route, explicit shutdown state and ACL evidence |

Capture native configuration dumps, ordered inventory items (including public record IDs), source sections, unsupported evidence, resolved/unresolved reference outcomes, validation, full/initial/deferred previews, Quick Search, and fast/full Excel sheet/cell types and values. Exclude temporary-disk diagnostics from the native semantic snapshot; retain them as measurements. Normalize only the generation-time cell via the existing workbook helper. Repeat in the same process and fail on unstable semantic projections. Record first-run and repeated analysis/preview/export times, allocation peaks, Linux cumulative process peak RSS and archive bytes. The warm TAR run reuses the catalog and archive metadata, not retained artifact copies. Each plane starts in a separate process.

Later typed locators are recorded in a separate `source_provenance` count and digest. The native configuration comparison omits namespaced `source_attributes.source_provenance` blocks and computed accounting/timing outputs; operation-only temporary-disk measurements are recorded separately from source facts. Full previews, deferred previews and Excel cells remain in the semantic comparison, preserving their public accounting projection.

## Reproduction

Run on a clean checkout using the repository-configured dependencies and native setup. Set `PYTHONHASHSEED=0` before launching Python. For each plane (`rest`, `tar`, `fdm`, `cli`):

```sh
python -m scripts.benchmarks.cisco_ftd_model_baseline --plane rest --output /tmp/ftd-baseline/rest.json
```

Save the complete four-plane baseline artifact outside source directories. Subsequent phases must use the same workload, Python and package versions, native mode, hash seed and stable OS/architecture/libc fingerprint; pass `--compare /tmp/ftd-baseline/rest.json` with the corresponding plane to compare exact semantic values. Review timings and host-kernel diagnostics separately. On GitHub use the FTD model phase gate workflow. Its JUnit artifacts distinguish vendor/collection, application/web and FortiGate/reporting failures. Do not replace the original evidence with a post-refactor run. The historical C7 cross-vendor comparison is also captured as a diagnostic, including its exit code and log; its older FortiGate results require independent review and are not the FTD phase acceptance baseline.

## Gate

The Phase A CI and synthetic evidence gate is accepted. The synthetic TAR is a scaling smoke workload, not representative customer archive memory acceptance. Authorized local representative archive measurement and full backend/native/browser/WASM/desktop verification remain required before final PR acceptance. No customer archive or secrets may be committed or uploaded.

Phase A evidence was reviewed before Phase B. Keep PR #234 draft and unmerged until the remaining phases and final acceptance gates pass.
