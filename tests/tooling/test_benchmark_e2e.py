from __future__ import annotations

import pytest

from scripts.benchmarks import benchmark_e2e


@pytest.mark.parametrize("vendor", benchmark_e2e.VENDORS)
def test_build_source_supports_all_vendors_and_sizes(vendor: str) -> None:
    small_text, small_label = benchmark_e2e.build_source(vendor, "small")
    medium_text, medium_label = benchmark_e2e.build_source(vendor, "medium")

    assert small_text
    assert small_label == "synthetic:scale=1"
    assert medium_label == "synthetic:scale=3"
    assert len(medium_text) > len(small_text)


def test_summarize_computes_expected_statistics() -> None:
    summary = benchmark_e2e._summarize([1.0, 2.0, 3.0, 4.0])
    assert summary is not None
    assert summary["count"] == 4
    assert summary["min"] == 1.0
    assert summary["median"] == 2.5
    assert summary["mean"] == 2.5
    assert summary["max"] == 4.0
    assert summary["p95"] >= 3.0
    assert benchmark_e2e._summarize([]) is None


def test_environment_metadata_includes_required_fields() -> None:
    meta = benchmark_e2e._environment_metadata()
    for key in (
        "commit_sha",
        "os",
        "python_version",
        "compiler_version",
        "cpu_count_logical",
        "total_ram_bytes",
    ):
        assert key in meta
