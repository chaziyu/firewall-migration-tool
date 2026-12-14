from concurrent.futures import ThreadPoolExecutor
import io
import threading
import time
import pytest
from flask import session

from fwmigrate.web import create_app, source_reporters
from fwmigrate.web_support.analysis_cache import AnalysisCache, SealedSourceStore, SourceSessionStore
from fwmigrate.web_support.request_source import (
    SourceCacheExpiredError,
    RequestSource,
    _clone_preview,
    _source_session_id,
    analyze_request_source,
    cache_source_analysis,
    compute_source_digest,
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


def test_analysis_cache_singleflights_concurrent_misses():
    worker_count = 8
    cache = AnalysisCache(max_entries=worker_count)
    barrier = threading.Barrier(worker_count)
    loader_started = threading.Event()
    release_loader = threading.Event()
    calls = [0]
    calls_lock = threading.Lock()
    shared_value = {"parsed": True}

    def loader():
        with calls_lock:
            calls[0] += 1
        loader_started.set()
        if not release_loader.wait(timeout=5):
            raise TimeoutError("test loader was not released")
        return shared_value

    def load():
        barrier.wait(timeout=3)
        return cache.get_or_load("fortigate", "same-digest", loader)

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        futures = [pool.submit(load) for _ in range(worker_count)]
        assert loader_started.wait(timeout=3)
        deadline = time.monotonic() + 3
        while cache.stats()["singleflight_waits"] < worker_count - 1 and time.monotonic() < deadline:
            time.sleep(0.001)
        release_loader.set()
        results = [future.result(timeout=5) for future in futures]

    assert calls == [1]
    assert all(result is shared_value for result in results)
    stats = cache.stats()
    assert stats["loads"] == 1
    assert stats["singleflight_waits"] == worker_count - 1


def test_analysis_cache_retries_failed_singleflight_load():
    cache = AnalysisCache()
    calls = [0]

    def loader():
        calls[0] += 1
        if calls[0] == 1:
            raise RuntimeError("temporary analysis failure")
        return {"parsed": True}

    with pytest.raises(RuntimeError, match="temporary analysis failure"):
        cache.get_or_load("palo_alto", "retry-digest", loader)
    assert cache.get_or_load("palo_alto", "retry-digest", loader) == {"parsed": True}
    assert calls == [2]
    assert cache.stats()["load_errors"] == 1


def test_cache_eviction_during_a_load_does_not_restore_the_invalidated_value():
    cache = AnalysisCache()
    loader_started = threading.Event()
    release_loader = threading.Event()
    old_value = {"revision": "old"}
    new_value = {"revision": "new"}

    def old_loader():
        loader_started.set()
        if not release_loader.wait(timeout=5):
            raise TimeoutError("test loader was not released")
        return old_value

    with ThreadPoolExecutor(max_workers=1) as pool:
        old_request = pool.submit(cache.get_or_load, "fortigate", "digest", old_loader)
        assert loader_started.wait(timeout=3)
        assert cache.evict("fortigate", "digest") is True
        assert cache.get_or_load("fortigate", "digest", lambda: new_value) is new_value
        release_loader.set()
        assert old_request.result(timeout=5) is old_value

    assert cache.get("fortigate", "digest") is new_value


def test_analysis_cache_enforces_estimated_memory_budget():
    cache = AnalysisCache(max_entries=8, max_bytes=250)
    cache.put("fortigate", "first", "x" * 100)
    cache.put("fortigate", "second", "y" * 100)

    assert cache.get("fortigate", "first") is None
    assert cache.get("fortigate", "second") == "y" * 100
    cache.put("fortigate", "oversized", "z" * 500)
    assert cache.get("fortigate", "oversized") is None
    assert cache.stats()["estimated_bytes"] <= cache.stats()["max_bytes"]


def test_source_session_store_scopes_digests_and_expires_entries():
    now = [10.0]
    store = SourceSessionStore(max_entries=2, ttl_seconds=5, clock=lambda: now[0])
    store.register("session-a", "fortigate", "digest-a")

    assert store.authorize("session-a", "fortigate", "digest-a") is True
    assert store.authorize("session-b", "fortigate", "digest-a") is False
    now[0] = 16.0
    assert store.authorize("session-a", "fortigate", "digest-a") is False
    assert len(store) == 0


def test_collected_source_analysis_can_be_reused_by_digest_but_asa_stays_uncached():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    cache = AnalysisCache()
    sealed = SealedSourceStore()
    app.extensions["analysis_cache"] = cache
    app.extensions["sealed_source_store"] = sealed
    text = "config system global\nend\n"
    digest = compute_source_digest(text, "fortigate")
    analysis = {"analysis": "reused"}
    with app.test_request_context("/api/test", method="POST", json={}):
        source_session = _source_session_id()
        cache_source_analysis("fortigate", digest, analysis, text)
    assert cache.get("fortigate", digest) is analysis
    assert sealed.get_text("fortigate", digest) == text
    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        session["_fwmigrate_source_session"] = source_session
        assert analyze_request_source({"source_digest": digest}, "fortigate").analysis is analysis

    asa_digest = compute_source_digest(text, "cisco_asa", collection_snapshot=True)
    with app.app_context():
        cache_source_analysis("cisco_asa", asa_digest, analysis, text)
    assert cache.get("cisco_asa", asa_digest) is None
    assert sealed.get_text("cisco_asa", asa_digest) is None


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
        session_id = _source_session_id()
        app.extensions["source_session_store"].register(session_id, "fortigate", digest)
        app.extensions["analysis_cache"].put("fortigate", digest, analysis)
        entry = analyze_request_source({"source_digest": digest}, "fortigate", metrics=metrics)

    assert entry.analysis is analysis
    assert metrics.metadata["cache_hit"] is True


def test_digest_cache_rejects_a_different_source_session():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    text = "config system global\nend\n"
    digest = compute_source_digest(text, "fortigate")
    app.extensions["analysis_cache"].put("fortigate", digest, {"reused": True})

    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        session["_fwmigrate_source_session"] = "owner-session"
        app.extensions["source_session_store"].register("owner-session", "fortigate", digest)
        assert analyze_request_source({"source_digest": digest}, "fortigate").analysis == {"reused": True}

    with app.test_request_context("/api/test", method="POST", json={"source_digest": digest}):
        session["_fwmigrate_source_session"] = "other-session"
        with pytest.raises(SourceCacheExpiredError, match="Cached source expired"):
            analyze_request_source({"source_digest": digest}, "fortigate")


def test_preview_digest_is_bound_to_the_request_session_cookie():
    app = create_app({"TESTING": True, "WEB_MODE": "local"})
    client = app.test_client()
    response = client.post(
        "/api/preview",
        data={
            "file": (io.BytesIO(b"config system global\n    set hostname SESSION-TEST\nend\n"), "fg.conf"),
            "source_vendor": "fortigate",
            "defer_details": "true",
        },
    )
    assert response.status_code == 200
    payload = response.get_json()
    digest = payload["source_digest"]
    assert response.headers.get("Set-Cookie")

    same_session = client.post(
        "/api/preview/section",
        json={"source_vendor": "fortigate", "source_digest": digest, "section": "addresses"},
    )
    other_session = app.test_client().post(
        "/api/preview/section",
        json={"source_vendor": "fortigate", "source_digest": digest, "section": "addresses"},
    )
    assert same_session.status_code == 200
    assert other_session.status_code == 410


def test_clone_preview_separates_mutable_analysis_state():
    analysis = {"config": {"policies": [{"name": "original"}]}}
    entry = RequestSource("fortigate", "digest", analysis)

    clone = _clone_preview(entry)
    clone["config"]["policies"][0]["name"] = "changed"  # type: ignore[index]

    assert clone is not analysis
    assert analysis["config"]["policies"][0]["name"] == "original"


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


def test_analysis_cache_bounds_concurrent_loads():
    cache = AnalysisCache(max_entries=4, max_concurrent_loads=2)
    active = 0
    max_active = 0
    lock = threading.Lock()
    barrier = threading.Barrier(2)

    def load(idx: int):
        nonlocal active, max_active
        with lock:
            active += 1
            max_active = max(max_active, active)
        if idx < 2:
            barrier.wait(timeout=2.0)
        with lock:
            active -= 1
        return {"idx": idx}

    threads = [threading.Thread(target=lambda i=i: cache.get_or_load("fortigate", f"d-{i}", lambda: load(i))) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=3.0)

    assert max_active <= 2
    assert len(cache) == 4


def test_sealed_source_store_uses_authenticated_encryption_and_deduplicates_admission():
    from cryptography.exceptions import InvalidTag

    store = SealedSourceStore(max_entries=2, ttl_seconds=60.0)
    text = "config system global\n    set hostname SEALED-GCM\nend\n"
    store.put_text("fortigate", "d-1", text)
    first_entry = store._cache._entries[("fortigate", "d-1")].value

    # Identical valid admission reuses existing sealed payload without re-sealing
    store.put_text("fortigate", "d-1", text)
    assert store._cache._entries[("fortigate", "d-1")].value is first_entry

    # Tampering with ciphertext must fail authenticated decryption
    tampered = type(first_entry)(
        ciphertext=bytes([first_entry.ciphertext[0] ^ 0xFF]) + first_entry.ciphertext[1:],
        key=first_entry.key,
        nonce=first_entry.nonce,
    )
    with pytest.raises(InvalidTag):
        tampered.unseal()
