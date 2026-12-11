from concurrent.futures import ThreadPoolExecutor
import io
import pytest

from fwmigrate.web import create_app, source_reporters
from fwmigrate.web_support.analysis_cache import AnalysisCache, SealedSourceStore
from fwmigrate.web_support.request_source import (
    analyze_request_source,
    cache_source_analysis,
    compute_source_digest,
    require_complete_collection,
)
from fwmigrate.source_reporting.metrics import SourceReportMetrics
from fwmigrate.collection.contracts import CollectedSource, CollectionPart, CollectionStatus
from fwmigrate.collection.snapshot import make_snapshot


def test_analysis_cache_lru_ttl_and_thread_safety():
    now = [100.0]
    cache = AnalysisCache(max_entries=2, ttl_seconds=10.0, clock=lambda: now[0])

    cache.put("fortigate", "d1", "a1")
    cache.put("fortigate", "d2", "a2")
    assert cache.get("fortigate", "d1") == "a1"  # refreshes d1 LRU order
    cache.put("fortigate", "d3", "a3")  # evicts d2
    assert cache.get("fortigate", "d2") is None
    assert cache.get("fortigate", "d1") == "a1"
    assert cache.get("fortigate", "d3") == "a3"

    now[0] = 111.0  # expires both
    assert len(cache) == 0
    assert cache.get("fortigate", "d1") is None

    calls = 0

    def loader():
        nonlocal calls
        calls += 1
        return {"parsed": True}

    assert cache.get_or_load("palo_alto", "dx", loader) == {"parsed": True}
    assert cache.get_or_load("palo_alto", "dx", loader) == {"parsed": True}
    assert calls == 1
    assert cache.evict("palo_alto", "dx") is True
    assert cache.evict("palo_alto", "dx") is False

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda idx: cache.put("fortigate", f"k{idx}", idx), range(50)))
    assert len(cache) <= 2


def test_collected_source_analysis_can_be_reused_by_digest_but_asa_stays_uncached():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    cache = AnalysisCache()
    sealed = SealedSourceStore()
    app.extensions["analysis_cache"] = cache
    app.extensions["sealed_source_store"] = sealed
    text = "config system global\nend\n"
    digest = compute_source_digest(text, "fortigate")
    analysis = {"analysis": "reused"}
    with app.app_context():
        cache_source_analysis("fortigate", digest, analysis, text)
    assert cache.get("fortigate", digest) is analysis
    assert sealed.get_text("fortigate", digest) == text
    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        assert analyze_request_source({"source_digest": digest}, "fortigate").analysis is analysis

    asa_digest = compute_source_digest(text, "cisco_asa", collection_snapshot=True)
    with app.app_context():
        cache_source_analysis("cisco_asa", asa_digest, analysis, text)
    assert cache.get("cisco_asa", asa_digest) is None
    assert sealed.get_text("cisco_asa", asa_digest) is None


def test_cached_partial_collection_keeps_completeness_gate_on_digest_lookup():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    text = "config system global\nend\n"
    snapshot = make_snapshot(CollectedSource(
        "fortigate",
        text,
        "partial.conf",
        "api",
        CollectionStatus.PARTIAL,
        {},
        (CollectionPart("system-global", "PARTIAL", False, 1),),
    ))
    digest = compute_source_digest(text, "fortigate", collection_snapshot=True)
    analysis = {"analysis": "parsed partial source"}
    with app.app_context():
        cache_source_analysis(
            "fortigate",
            digest,
            analysis,
            text,
            collection_status=CollectionStatus.PARTIAL,
            evidence=snapshot,
        )

    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        entry = analyze_request_source({"source_digest": digest}, "fortigate")

    assert entry.analysis is analysis
    assert entry.collection_status is CollectionStatus.PARTIAL
    assert entry.evidence["parts"][0]["complete"] is False
    with pytest.raises(ValueError, match="complete live collection"):
        require_complete_collection(entry)


def test_sealed_source_store_compresses_and_obfuscates_plaintext():
    now = [0.0]
    store = SealedSourceStore(max_entries=2, ttl_seconds=60.0, clock=lambda: now[0])
    secret_text = "config system global\n    set hostname SECRET-FIREWALL-01\nend\n" * 4
    store.put_text("fortigate", "digest-1", secret_text)

    entry = store._cache._entries[("fortigate", "digest-1")].value
    assert b"SECRET-FIREWALL-01" not in entry.ciphertext
    assert store.get_text("fortigate", "digest-1") == secret_text


def test_analyze_request_source_uses_app_cache_only_when_requested(monkeypatch):
    app = create_app({"TESTING": True, "WEB_MODE": "local"})

    reporter = source_reporters.get("fortigate")
    original = reporter.analyze_source
    calls = []

    def counting_analyze(source, **options):
        calls.append(source)
        return original(source, **options)

    monkeypatch.setattr(reporter, "analyze_source", counting_analyze)
    sample = "config system global\n    set hostname FG-CACHE-TEST\nend\n"

    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        first = analyze_request_source({}, "fortigate", use_cache=True)
    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        second = analyze_request_source({}, "fortigate", use_cache=True)
    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        third = analyze_request_source({}, "fortigate", use_cache=False)

    assert first.analysis is second.analysis
    assert third.analysis is not first.analysis
    assert len(calls) == 2


def test_metrics_do_not_bypass_requested_analysis_cache(monkeypatch):
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    reporter = source_reporters.get("fortigate")
    original = reporter.analyze_source
    calls = []

    def counting_analyze(source, **options):
        calls.append(source)
        return original(source, **options)

    monkeypatch.setattr(reporter, "analyze_source", counting_analyze)
    sample = "config system global\n    set hostname FG-METRICS-CACHE\nend\n"
    first_metrics, second_metrics = SourceReportMetrics(), SourceReportMetrics()
    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        analyze_request_source({}, "fortigate", metrics=first_metrics, use_cache=True)
    with app.test_request_context("/api/test", method="POST", data={"file": (io.BytesIO(sample.encode()), "fg.conf")}):
        analyze_request_source({}, "fortigate", metrics=second_metrics, use_cache=True)

    assert calls == [sample]
    assert first_metrics.metadata["cache_hit"] is False
    assert second_metrics.metadata["cache_hit"] is True
    assert "source analysis" not in {stage.stage for stage in second_metrics.stages}


def test_digest_cache_reports_metrics_hit():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    text = "config system global\nend\n"
    digest = compute_source_digest(text, "fortigate")
    analysis = {"reused": True}
    app.extensions["analysis_cache"].put("fortigate", digest, analysis)
    metrics = SourceReportMetrics()

    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        entry = analyze_request_source({"source_digest": digest}, "fortigate", metrics=metrics)

    assert entry.analysis is analysis
    assert metrics.metadata["cache_hit"] is True


def test_asa_collection_snapshot_does_not_enter_text_only_digest_cache():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    source = "hostname asa-cache\ninterface GigabitEthernet0/0\n nameif outside\n"
    snapshot = make_snapshot(CollectedSource(
        "cisco_asa", source, "asa.cfg", "ssh", CollectionStatus.SUCCESS,
        {"multi_context": False}, (CollectionPart("running-config", "SUCCESS", True, 1),),
    ))
    with app.test_request_context("/api/test", method="POST", json={"source": snapshot}):
        entry = analyze_request_source({"source": snapshot}, "cisco_asa", use_cache=True)
    assert app.extensions["analysis_cache"].get("cisco_asa", entry.source_digest) is None
    assert app.extensions["sealed_source_store"].get_text("cisco_asa", entry.source_digest) is None
    with app.test_request_context("/api/test", method="POST", json={"source_digest": entry.source_digest}):
        with pytest.raises(ValueError, match="Cached source expired"):
            analyze_request_source({"source_digest": entry.source_digest}, "cisco_asa", use_cache=True)
