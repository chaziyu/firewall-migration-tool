from concurrent.futures import ThreadPoolExecutor
import threading

import pytest

from fwmigrate.infrastructure.cache import AnalysisCache, SealedSourceStore, SourceSessionStore
from fwmigrate.infrastructure.cache.analysis_cache import _estimate_size_bytes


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
        import time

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


def test_analysis_cache_rejects_size_estimates_after_traversal_limit():
    limit_bytes = 1_000_000_000
    value = list(range(100_001))
    assert _estimate_size_bytes(value, limit_bytes) == limit_bytes + 1


def test_analysis_cache_attaches_budgeted_derived_values_until_eviction():
    cache = AnalysisCache(max_entries=4, max_bytes=1_000_000)
    cache.put("fortigate", "digest", {"analysis": "ready"})
    built = []

    def builder():
        value = {"index": [1, 2, 3]}
        built.append(value)
        return value

    first = cache.get_or_build_derived("fortigate", "digest", "where-used", builder)
    second = cache.get_or_build_derived("fortigate", "digest", "where-used", builder)
    assert first is second
    assert built == [first]
    assert cache.stats()["estimated_bytes"] > 0

    assert cache.evict("fortigate", "digest") is True
    assert cache.get_or_build_derived("fortigate", "digest", "where-used", builder) is not first


def test_analysis_cache_singleflights_derived_index_builds():
    cache = AnalysisCache(max_entries=2)
    cache.put("palo_alto", "digest", {"analysis": True})
    started = threading.Event()
    release = threading.Event()
    calls = []

    def builder():
        calls.append(True)
        started.set()
        assert release.wait(timeout=5)
        return {"index": [1]}

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(cache.get_or_build_derived, "palo_alto", "digest", "where-used", builder)
        assert started.wait(timeout=3)
        second = pool.submit(cache.get_or_build_derived, "palo_alto", "digest", "where-used", builder)
        release.set()
        assert first.result(timeout=5) is second.result(timeout=5)

    assert calls == [True]
    assert cache.stats()["singleflight_waits"] == 1


def test_source_session_store_scopes_digests_and_expires_entries():
    now = [10.0]
    store = SourceSessionStore(max_entries=2, ttl_seconds=5, clock=lambda: now[0])
    store.register("session-a", "fortigate", "digest-a")

    assert store.authorize("session-a", "fortigate", "digest-a") is True
    assert store.authorize("session-b", "fortigate", "digest-a") is False
    now[0] = 16.0
    assert store.authorize("session-a", "fortigate", "digest-a") is False
    assert len(store) == 0


def test_sealed_source_store_compresses_and_obfuscates_plaintext():
    now = [0.0]
    store = SealedSourceStore(max_entries=2, ttl_seconds=60.0, clock=lambda: now[0])
    secret_text = "config system global\n    set hostname SECRET-FIREWALL-01\nend\n" * 4
    store.put_text("fortigate", "digest-1", secret_text)

    entry = store._cache._entries[("fortigate", "digest-1")].value
    assert b"SECRET-FIREWALL-01" not in entry.ciphertext
    assert store.get_text("fortigate", "digest-1") == secret_text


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


def test_analysis_cache_retains_over_100k_objects_and_records_observability():
    cache = AnalysisCache(max_entries=4, max_bytes=64 * 1024 * 1024, max_estimate_objects=1_000_000)
    large_list = list(range(120_000))
    cache.put("fortigate", "d-120k", large_list)
    assert cache.get("fortigate", "d-120k") is large_list
    assert cache.get("fortigate", "missing") is None

    derived = cache.get_or_build_derived("fortigate", "d-120k", "idx", lambda: {"items": [1, 2, 3]})
    assert cache.get_or_build_derived("fortigate", "d-120k", "idx", lambda: {"items": [4]}) is derived

    stats = cache.stats()
    assert stats["hits"] == 2
    assert stats["cache_hits"] == 2
    assert stats["misses"] == 1
    assert stats["cache_misses"] == 1
    assert stats["rejected_by_byte_limit"] == 0
    assert stats["rejected_by_traversal_limit"] == 0
    assert stats["objects_visited"] >= 120_000
    assert stats["estimation_time_ms"] >= 0.0
    assert stats["derived_cache_hits"] == 1
    assert stats["derived_cache_bytes"] > 0

    cache.evict("fortigate", "d-120k")
    assert cache.stats()["derived_cache_bytes"] == 0


def test_analysis_cache_tracks_rejection_reasons_and_handles_cycles_and_shared_refs():
    cache_bytes = AnalysisCache(max_entries=4, max_bytes=200, max_estimate_objects=50)
    cache_bytes.put("fortigate", "too-big", "x" * 500)
    assert cache_bytes.stats()["rejected_by_byte_limit"] == 1
    assert cache_bytes.stats()["rejected_by_traversal_limit"] == 0

    cache_objs = AnalysisCache(max_entries=4, max_bytes=100_000, max_estimate_objects=50)
    cache_objs.put("fortigate", "too-many", list(range(60)))
    assert cache_objs.stats()["rejected_by_byte_limit"] == 0
    assert cache_objs.stats()["rejected_by_traversal_limit"] == 1

    # Circular graph terminates and shared reference is counted once
    shared = {"payload": "y" * 100}
    node: dict[str, object] = {"a": shared, "b": shared}
    node["self"] = node
    sz_once = _estimate_size_bytes(shared, 100_000)
    sz_graph = _estimate_size_bytes(node, 100_000)
    assert sz_graph < sz_once * 2 + 500


def test_estimate_size_accounts_native_without_double_counting():
    import sys
    from fwmigrate.analysis.objects.ip_index import IPIntervalIndex

    idx = IPIntervalIndex.build([(i, f"10.0.{i // 250}.{i % 250}/32") for i in range(1, 200)])
    est = _estimate_size_bytes(idx, 10_000_000)
    assert est == sys.getsizeof(idx)
    assert est < idx.__sizeof__() + 128

    class _FakeCompactAst:
        __module__ = "fwmigrate.vendors.fortigate.compact_ast"

        def __init__(self) -> None:
            self.tag = "ok"

        def memory_usage_bytes(self) -> int:
            return 4096

    ast_obj = _FakeCompactAst()
    est_ast = _estimate_size_bytes(ast_obj, 10_000_000)
    assert est_ast >= 4096



def test_derived_admission_never_evicts_core_and_reclaims_derived_lru():
    cache = AnalysisCache(max_entries=4, max_bytes=10000)
    core = b"c" * 4000
    cache.put("fortigate", "a", core)
    first = cache.get_or_build_derived("fortigate", "a", "first", lambda: b"a" * 3000)
    second = cache.get_or_build_derived("fortigate", "a", "second", lambda: b"b" * 3000)
    assert cache.get("fortigate", "a") is core
    assert cache.stats()["derived_evictions"] == 1
    assert cache.get_or_build_derived("fortigate", "a", "second", lambda: None) is second
    large = cache.get_or_build_derived("fortigate", "a", "large", lambda: b"x" * 7000)
    assert len(large) == 7000
    assert cache.get("fortigate", "a") is core
    assert cache.stats()["derived_admission_skips"] == 1
    assert cache.get_or_build_derived("fortigate", "a", "first", lambda: b"new") != first
    assert cache.stats()["estimated_bytes"] <= 10000
    cache.clear()
    assert cache.stats()["derived_cache_bytes"] == 0
    assert cache.stats()["core_cache_bytes"] == 0


def test_core_retention_uses_lru_without_session_pinning():
    cache = AnalysisCache(max_entries=2, max_bytes=10000)
    cache.put("fortigate", "old", b"a" * 1000)
    cache.put("fortigate", "recent", b"i" * 1000)
    assert cache.get("fortigate", "old") is not None
    cache.put("fortigate", "new", b"n" * 1000)
    assert cache.has_valid("fortigate", "old")
    assert not cache.has_valid("fortigate", "recent")
    assert cache.has_valid("fortigate", "new")


def test_repeated_put_of_same_core_does_not_repeat_estimation():
    cache = AnalysisCache()
    core = {"rows": list(range(100))}
    cache.put("fortigate", "digest", core)
    stats = cache.stats()
    cache.put("fortigate", "digest", core)
    assert cache.stats()["objects_visited"] == stats["objects_visited"]
    assert cache.get("fortigate", "digest") is core


def test_new_core_admission_survives_full_cache():
    cache = AnalysisCache(max_entries=2, max_bytes=10000)
    for key in ("old", "recent"):
        cache.put("fortigate", key, key.encode() * 100)
    new_core = b"new" * 100
    assert cache.get_or_load("fortigate", "new", lambda: new_core) is new_core
    assert cache.has_valid("fortigate", "new")
    assert not cache.has_valid("fortigate", "old")
    assert cache.has_valid("fortigate", "recent")
    assert cache.stats()["entries"] == 2


@pytest.mark.parametrize("invalidate", ["clear", "evict"])
def test_pending_put_cannot_republish_after_invalidation(monkeypatch, invalidate):
    from fwmigrate.infrastructure.cache import analysis_cache as cache_module

    cache = AnalysisCache()
    started = threading.Event()
    release = threading.Event()
    original = cache_module._estimate_size_with_stats

    def blocked(value, *args, **kwargs):
        if value == "old":
            started.set()
            assert release.wait(timeout=5)
        return original(value, *args, **kwargs)

    monkeypatch.setattr(cache_module, "_estimate_size_with_stats", blocked)
    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(cache.put, "fortigate", "digest", "old")
        try:
            assert started.wait(timeout=5)
            if invalidate == "clear":
                cache.clear()
            else:
                assert cache.evict("fortigate", "digest")
            cache.put("fortigate", "digest", "new")
        finally:
            release.set()
        pending.result(timeout=5)
    assert cache.get("fortigate", "digest") == "new"
    assert cache.stats()["entries"] == 1


def test_release_derived_preserves_core_and_rebuilds_only_derived():
    cache = AnalysisCache(max_entries=2, max_bytes=1024 * 1024)
    core = {"source": "synthetic"}
    cache.put("fortigate", "digest", core)
    cache.get_or_build_derived("fortigate", "digest", "preview", lambda: {"rows": [1, 2, 3]})
    assert cache.stats()["derived_cache_bytes"] > 0
    assert cache.release_derived() == 1
    assert cache.stats()["derived_cache_bytes"] == 0
    assert cache.get("fortigate", "digest") is core
    assert cache.release_derived() == 0
    assert cache.get_or_build_derived("fortigate", "digest", "preview", lambda: {"rows": [4]}) == {"rows": [4]}
