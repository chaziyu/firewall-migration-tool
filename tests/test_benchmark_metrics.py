from scripts.benchmarks.benchmark_excel_exports import peak_rss_bytes


def test_benchmark_peak_rss_is_available():
    assert peak_rss_bytes() > 0
