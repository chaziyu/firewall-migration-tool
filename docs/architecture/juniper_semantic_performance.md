# Juniper semantic performance results

## Changes

- Scalar candidate history now indexes duplicate candidates and finds the latest effective candidate from the end of the ordered history. Candidate records remain in source order and shadowed candidates remain available.
- Member candidate shadowing uses an indexed lookup by semantic value.
- Policy creation uses a per-context key index while keeping the source-ordered policy list unchanged.
- Juniper deferred previews omit effective objects and inheritance from the initial relationship payload. The section endpoint projects each requested section directly from cached analysis. Detailed provenance rows are generated from candidate history and redact values whose field keys are sensitive.
- Juniper token sanitization computes the NTP server position once per command instead of rebuilding and searching a lowercased token list for every token.
- C++ was not extended. The remaining profiled work is Python handler dispatch and effective derived-view construction. Those paths carry Juniper semantics and are not safe to replace with a tokenizer-only native path.

## Benchmark method

Run `.venv\Scripts\python.exe -m scripts.benchmarks.benchmark_juniper_semantics` (or `scripts/benchmarks/benchmark_juniper_semantics.py`) with the repository `.venv` Python. The script measures analysis time, command evaluation time, deferred-preview time, JSON payload size, and traced Python peak memory. It runs the previous list-scan candidate and policy lookups, then the indexed lookups, on identical generated input. Each reported comparison used one untraced timing iteration and one separate `tracemalloc` memory pass. The results are directional measurements from this Windows development machine.

The `prior-727KiB-hostname-synthetic` fixture reproduces the earlier synthetic workload dimensions: 744,448 bytes, 19,404 lines, and 9,741 repeated hostname assignments. No real 727 KB Juniper configuration was present in the supplied attachments or repository, so this does not establish performance on a device backup.

## Results

| Workload | Analysis, old → indexed | Evaluation, old → indexed | Preview, old → indexed | Payload | Peak memory, old → indexed |
|---|---:|---:|---:|---:|---:|
| Realistic 1,000 commands | 490 → 513 ms | 105 → 106 ms | 119 → 125 ms | 788,706 B, unchanged | 19.1 → 19.3 MB |
| Realistic 5,000 commands | 2,910 → 3,019 ms | 695 → 668 ms | 631 → 745 ms | 3,671,700 B, unchanged | 97.2 → 99.7 MB |
| Realistic 10,000 commands | 7,543 → 6,922 ms | 1,993 → 1,633 ms | 1,419 → 1,256 ms | 7,277,666 B, unchanged | 193.5 → 196.9 MB |
| Realistic 20,000 commands | 18,452 → 14,463 ms | 5,339 → 3,469 ms | 2,793 → 2,509 ms | 13,397,988 B, unchanged | 379.8 → 387.5 MB |
| Repeated hostname, 1,000 commands | 424 → 184 ms | 290 → 57 ms | 50 → 50 ms | 64,924 B, unchanged | 9.05 → 9.05 MB |
| Prior 727 KiB hostname stress | 30,716 → 2,104 ms | 29,302 → 590 ms | 504 → 579 ms | 624,350 B, unchanged | 88.6 → 88.7 MB |

The repeated scalar stress case shows the strongest result: evaluation dropped by about 98% on the prior 727 KiB synthetic workload. On the realistic 20,000-command fixture, analysis dropped about 22% and evaluation about 35%. The small 1,000- and 5,000-command results are within ordinary run-to-run variance, with preview time higher in this single run at 5,000 commands.

The indexed history adds a small memory cost. Peak traced memory was about 2% higher at 20,000 commands. Payloads remained byte-for-byte the same size in each old/new comparison; deferred sections keep effective objects and inheritance out of the initial payload.

## Profile after optimization

A `cProfile` run over the 5,000-command realistic fixture showed the remaining cumulative cost concentrated in Juniper derived-view construction, effective-object evaluation, and Python command-handler dispatch. After the NTP sanitizer fix, repeated token-list lowercasing no longer dominated. This profile did not identify a self-contained native operation whose acceleration would avoid rewriting semantic behavior, so native semantic acceleration remains deferred.
