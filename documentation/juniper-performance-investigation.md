# Juniper SRX performance investigation

## Method

`scripts/benchmark_juniper_semantics.py` generates deterministic 1k, 5k, 10k and 20k display-set command workloads. The legacy and candidate paths run in interleaved pairs, with order reversed on alternating iterations. Wall timing, memory tracing and cProfile are separate runs. Each workload records its input SHA-256, timing samples, memory peak and preview payload SHA-256 agreement. Raw results are in [scale JSON](juniper-performance-scale.json); the earlier single-pass run is retained in [single-pass JSON](juniper-performance-scale-single-pass.json). Profile summaries are in [profile JSON](juniper-performance-profile.json) and [profile text files](juniper-performance-profiles/realistic-1000-legacy.txt).

## Isolated three-sample scale results

Times below are medians in milliseconds. Percent is candidate versus legacy. This run was performed after the full test jobs ended. Three samples were collected per mode and workload.

| Commands | Analysis legacy → candidate | Evaluation legacy → candidate | Preview legacy → candidate | Peak memory legacy → candidate |
|---:|---:|---:|---:|---:|
| 1,000 | 477 → 493 (+3.3%) | 98 → 99 (+0.6%) | 130 → 128 (-1.8%) | 18.78 → 18.82 MB (+0.2%) |
| 5,000 | 3,038 → 2,873 (-5.5%) | 751 → 590 (-21.5%) | 667 → 650 (-2.7%) | 96.96 → 98.59 MB (+1.7%) |
| 10,000 | 7,574 → 6,612 (-12.7%) | 1,880 → 1,500 (-20.2%) | 1,464 → 1,500 (+2.5%) | 195.23 → 198.52 MB (+1.7%) |
| 20,000 | 18,384 → 14,018 (-23.8%) | 5,384 → 3,339 (-38.0%) | 2,564 → 2,629 (+2.6%) | 384.17 → 389.66 MB (+1.4%) |

Preview payload bytes and digests matched at every scale. Analysis/evaluation improvements grow with input size, but the 1k analysis is 3.3% slower and preview is 2.5–2.6% slower at 10k/20k. Memory is 0.2–1.7% higher. The run had no concurrent test jobs, but three samples still provide limited variance evidence. Treat this as an indicative improvement on these deterministic workloads, not a general performance guarantee. Raw results are in [isolated scale JSON](juniper-performance-scale-isolated.json).

## Profile findings and decision

The separate 1k cProfile highlights repeated work in derived-view construction/effective configuration evaluation, Juniper command evaluation, token sanitization and provenance construction. Profile instrumentation changes runtime substantially; these are hotspot leads only. The isolated scale run supports the indexed candidate path for medium/large inputs, but does not isolate repeated evaluation or provenance accumulation as the cause of the earlier regression. No additional optimization was made without that evidence. Preserve the source and provenance semantics.

The older repeated-hostname pre/post run recorded in [remaining-gap progress](juniper-remaining-gaps-progress.md) showed a 9.8% analysis median increase and 3.6% preview increase, with high run variation. The seven-iteration legacy/candidate attempt did not complete and is not evidence.

## Remaining performance work

- Repeat the isolated comparison with at least seven samples before using it as a release performance claim.
- Profile the actual `/api/preview` path separately from parsing, derived views, serialization and browser rendering.
- Investigate repeated evaluation/provenance accumulation only when isolated wall timings identify one as the cause.
- Keep output digests, unresolved-reference accounting, source command counts and required provenance identical when testing optimizations.
