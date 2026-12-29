# FortiGate model organisation baseline

Measured on 29 December 2026. Phase 2 moved source model definitions into domain modules. The Phase 1 baseline
was `db7c123`. The comparison used the same Windows Python 3.14 environment,
native extensions and a synthetic configuration with 3,000 addresses across
three VDOMs. Three fresh processes were run for each version, alternating before
and after. Extraction is the median of five runs per process.

| Median | Phase 1 | Phase 2 |
| --- | ---: | ---: |
| Cold model import | 847 ms | 887 ms |
| Extraction | 87.8 ms | 86.2 ms |
| Analysis with allocation tracing | 792 ms | 784 ms |
| Preview with allocation tracing | 1,700 ms | 1,682 ms |
| Fast export with allocation tracing | 2,696 ms | 2,697 ms |
| Peak traced Python allocations | 36.67 MB | 36.68 MB |

These are local diagnostic measurements. They exclude native allocations and
depend on system load. No live-device or customer-backup performance was
measured. The Phase 2 cold import increased by approximately 4.7%.

Run `python -m scripts.benchmarks.fortigate_model` in fresh processes to
measure the current checkout. Compare with the same environment and workload.
