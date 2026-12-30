# FortiGate extraction E1 baseline

Baseline commit `4aadd43`, Windows Python 3.14, native evaluator enabled.
Synthetic fixtures and individual samples are recorded in
[metrics](fortigate_extraction_e1_metrics.json). Each fresh process warms up
once and takes five timed samples. The mixed fixture includes global/VDOM
collisions, IPv6, SD-WAN, IPsec, repeated edits, malformed values, nested
source-only sections and unknown syntax. Its size is fixed. Other shapes use
1,000 addresses per VDOM. Source hashes identify the exact generated input.

| Shape | Parse ms | Extract ms | Analysis ms | Peak RSS MiB |
| --- | ---: | ---: | ---: | ---: |
| Single | 1.48 | 23.97 | 44.28 | 71.5 |
| Multi-VDOM | 4.95 | 78.41 | 139.83 | 83.0 |
| Repeated | 3.76 | 46.60 | 72.66 | 78.9 |
| Mixed | 0.05 | 0.80 | 1.56 | 66.7 |

Times are medians. RSS is the Windows process peak, including imports and
previous samples. The script reports current RSS on platforms without a peak
counter. Analysis includes parsing, extraction, derived views and validation.

`python -m scripts.benchmarks.benchmark_fortigate_extraction --shape mixed --samples 5 --instrument`
produces timings and counts without source values. Repeat with `single`,
`multi-vdom` and `repeated`. Instrumentation runs separately and adds roughly
17–24 times the uninstrumented extraction time on this host. Its inclusive
timings overlap and cannot be added. Use uninstrumented samples for comparisons.
Index lookup counts cover `iter_edits` and `iter_configs`; metadata also reads
the index directly. Cache counts cover the extraction cache. Constructor counts
measure Python `BaseModel.__init__` calls, not all native allocations.

The single and multi-VDOM runs had 1,000 and 3,000 evaluation misses respectively,
followed by the same number of inventory hits. Repeated edits required distinct
per-occurrence evaluations. The mixed run recorded ten hits. All four shapes
had one index build. No production instrumentation was added.

Phase 7 full regression passed 3,030 tests and 21 subtests. E1 adds inventory,
unknown-path and native/fallback snapshot tests. The inventory probe matched all
379 registered paths. No production extraction semantics changed.
