# Cisco FTD model refactor — Phase A

## Status: evidence collection pending

- Original production baseline: `37c0196c8d820de2dc06145935e33befacd7810c` (rebased PR #234).
- The existing lightweight CI run [52639842764](https://github.com/chaziyu/firewall-migration-tool/actions/runs/52639842764) passed compile and repository-format validation only. It does not establish targeted test or reporting parity.
- This change adds synthetic baseline tooling, not production model changes. The new phase gate checks the actual PR head, using the configured Python 3.14 and native build.
- Prior `reporting_parity.py` measures an FMC REST bundle but does not cover all four Cisco FTD input planes. Its canonical value and workbook projection are reused by the dedicated capture.

## Workloads and evidence

| Plane | Fixture |
| --- | --- |
| REST | Existing synthetic FMC reporting fixture, explicit resolved and missing network reference |
| TAR | Nested archive, two device revisions, SQLite deployment, manifest-matched VMS snapshot, selected CLI member, unresolved selector, unknown record and 1,200 URL values per revision |
| FDM | Synthetic REST bundle with explicit domain and network object |
| CLI | Synthetic interfaces, address and route, explicit shutdown state and ACL evidence |

Capture native configuration dumps, ordered inventory items (including public record IDs), source sections, unsupported evidence, resolved/unresolved reference outcomes, validation, full/initial/deferred previews, Quick Search, and fast/full Excel sheet/cell types and values. Exclude temporary-disk diagnostics from the native semantic snapshot; retain them as measurements. Normalize only the generation-time cell via the existing workbook helper. Repeat in the same process and fail on unstable semantic projections. Record first-run and repeated analysis/preview/export times, allocation peaks, Linux cumulative process peak RSS and archive bytes. The warm TAR run reuses the catalog and archive metadata, not retained artifact copies. Each plane starts in a separate process.

## Reproduction

Run on a clean checkout using the repository-configured dependencies and native setup. Set `PYTHONHASHSEED=0` before launching Python. For each plane (`rest`, `tar`, `fdm`, `cli`):

```sh
python -m scripts.benchmarks.cisco_ftd_model_baseline --plane rest --output /tmp/ftd-baseline/rest.json
```

Save the complete four-plane baseline artifact outside source directories. Subsequent phases must use the exact same workload, environment and native mode; pass `--compare /tmp/ftd-baseline/rest.json` with the corresponding plane to compare exact semantic values. Review timings separately. On GitHub use the FTD model phase gate workflow. Its JUnit artifacts distinguish vendor/collection, application/web and FortiGate/reporting failures. Do not replace the original evidence with a post-refactor run. The historical C7 cross-vendor comparison is also captured as a diagnostic, including its exit code and log; its older FortiGate results require independent review and are not the FTD phase acceptance baseline.

## Gate

Phase A is **not accepted** until the actual regression results, stable four-plane snapshots and measurements are inspected and recorded. Existing failures must be identified and addressed or documented as unrelated. Synthetic TAR is a scaling smoke workload, not representative customer archive memory acceptance; authorized local representative archive measurement and full native/browser/desktop verification remain required before final acceptance. No customer archive or secrets may be committed or uploaded.

Phase B must not begin until Phase A evidence is reviewed. Keep PR #234 draft and unmerged.
