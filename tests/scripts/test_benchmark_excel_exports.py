from argparse import Namespace
from pathlib import Path

import pytest

from scripts.benchmarks import benchmark_excel_exports as benchmark


@pytest.mark.parametrize("vendor", tuple(benchmark.FIXTURES))
def test_synthetic_source_generation_covers_all_vendors_and_scales(vendor, monkeypatch) -> None:
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts" / "benchmarks"))
    small = benchmark.source_for(Namespace(input=None, vendor=vendor, scale=1, workload="synthetic"))
    medium = benchmark.source_for(Namespace(input=None, vendor=vendor, scale=2, workload="synthetic"))
    repeated = benchmark.source_for(Namespace(input=None, vendor=vendor, scale=1, workload="synthetic"))

    assert small == repeated
    assert len(medium) > len(small)
    assert isinstance(small, str)


def test_shape_digest_ignores_source_values_but_tracks_structure() -> None:
    first = {"objects": [{"name": "first-name", "address": "192.0.2.1"}]}
    equivalent_shape = {"objects": [{"name": "second-name", "address": "198.51.100.9"}]}
    different_shape = {"objects": [{"name": "first-name", "address": "192.0.2.1"}, {}]}

    assert benchmark._shape_digest(first) == benchmark._shape_digest(equivalent_shape)
    assert benchmark._shape_digest(first) != benchmark._shape_digest(different_shape)


def test_content_digest_is_canonical_and_value_sensitive() -> None:
    assert benchmark._content_digest({"a": 1, "b": 2}) == benchmark._content_digest({"b": 2, "a": 1})
    assert benchmark._content_digest({"a": 1}) != benchmark._content_digest({"a": 2})
    assert benchmark._content_digest({"values": {"a", "b"}}) == benchmark._content_digest({"values": frozenset({"b", "a"})})


def test_cache_instrumentation_reports_hit_and_miss_counts() -> None:
    class Cache:
        value = None

        def get(self, _vendor, _digest):
            return self.value

    cache = Cache()
    stats, _lock = benchmark._instrument_cache(Namespace(extensions={"analysis_cache": cache}))

    assert cache.get("fortigate", "digest") is None
    cache.value = object()
    assert cache.get("fortigate", "digest") is cache.value
    assert stats == {"hits": 1, "misses": 1}


def test_benchmark_peak_rss_is_available() -> None:
    assert benchmark.peak_rss_bytes() > 0
