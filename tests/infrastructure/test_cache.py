"""Critical cache, resource and source-isolation contracts."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Barrier, Event, Lock

import pytest
from cryptography.exceptions import InvalidTag

from fwmigrate.infrastructure.cache import AnalysisCache, SealedPayload, SealedSourceStore, SourceSessionStore


def test_cache_lifecycle():
    now = [0.0]
    cache = AnalysisCache(max_entries=1, ttl_seconds=5, clock=lambda: now[0])
    cache.put("fortigate", "first", "analysis")
    assert cache.get("fortigate", "first") == "analysis"
    cache.put("fortigate", "second", "new")
    assert cache.get("fortigate", "first") is None
    assert cache.get("fortigate", "second") == "new"
    now[0] = 6
    assert cache.get("fortigate", "second") is None
    cache.put("fortigate", "third", "analysis")
    cache.evict("fortigate", "third")
    assert cache.get("fortigate", "third") is None


def test_cache_memory_limit():
    cache = AnalysisCache(max_bytes=10_000)
    core = b"c" * 4000
    cache.put("fortigate", "digest", core)
    cache.get_or_build_derived("fortigate", "digest", "first", lambda: b"a" * 3000)
    cache.get_or_build_derived("fortigate", "digest", "second", lambda: b"b" * 3000)
    cache.get_or_build_derived("fortigate", "digest", "large", lambda: b"x" * 7000)
    assert cache.get("fortigate", "digest") == core
    assert cache.get_derived("fortigate", "digest", "large") is None
    assert cache.stats()["estimated_bytes"] <= 10_000

    cache.release_derived()
    assert cache.get("fortigate", "digest") == core
    assert cache.get_derived("fortigate", "digest", "second") is None
    cache.put("fortigate", "oversized", b"x" * 20_000)
    assert cache.get("fortigate", "oversized") is None

    cycle = {}
    cycle["self"] = cycle
    cache.put("fortigate", "cycle", cycle)
    assert cache.has_valid("fortigate", "cycle")


def test_cache_concurrent_access():
    cache = AnalysisCache(max_concurrent_loads=2)
    start = Barrier(4)
    calls = []

    def load_shared():
        calls.append(True)
        return "analysis"

    def request():
        start.wait(timeout=5)
        return cache.get_or_load("fortigate", "shared", load_shared)

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(request) for _ in range(4)]
        assert all(future.result(timeout=5) == "analysis" for future in futures)
    assert len(calls) == 1

    # Distinct expensive loads must also respect the concurrency limit.
    pair = Barrier(2)
    lock = Lock()
    active = 0

    def load_distinct():
        nonlocal active
        with lock:
            active += 1
        try:
            pair.wait(timeout=5)
            with lock:
                assert active <= 2
            return "analysis"
        finally:
            with lock:
                active -= 1

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [
            pool.submit(cache.get_or_load, "fortigate", str(i), load_distinct)
            for i in range(4)
        ]
        assert all(future.result(timeout=10) == "analysis" for future in futures)


def test_cache_failed_load_recovery():
    cache = AnalysisCache()

    def fail():
        raise RuntimeError("analysis failed")

    with pytest.raises(RuntimeError, match="analysis failed"):
        cache.get_or_load("fortigate", "digest", fail)
    assert cache.get_or_load("fortigate", "digest", lambda: "recovered") == "recovered"


def test_cache_invalidation_safety():
    cache = AnalysisCache()
    started = Event()
    release = Event()

    def load_old():
        started.set()
        assert release.wait(timeout=5)
        return "old"

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(cache.get_or_load, "fortigate", "digest", load_old)
        try:
            assert started.wait(timeout=5)
            cache.evict("fortigate", "digest")
            cache.put("fortigate", "digest", "new")
        finally:
            release.set()
        pending.result(timeout=5)
    assert cache.get("fortigate", "digest") == "new"


def test_source_session_isolation():
    now = [0.0]
    store = SourceSessionStore(ttl_seconds=5, clock=lambda: now[0])
    store.register("session-a", "fortigate", "digest")
    assert store.authorize("session-a", "fortigate", "digest")
    assert not store.authorize("session-b", "fortigate", "digest")
    assert not store.authorize("session-a", "palo_alto", "digest")
    now[0] = 6
    assert not store.authorize("session-a", "fortigate", "digest")


def test_sealed_source_integrity():
    store = SealedSourceStore()
    source = "synthetic configuration"
    store.put_text("fortigate", "digest", source)
    assert store.get_text("fortigate", "digest") == source

    payload = SealedPayload.seal(source.encode())
    assert source.encode() not in payload.ciphertext
    corrupted = replace(payload, ciphertext=bytes([payload.ciphertext[0] ^ 1]) + payload.ciphertext[1:])
    with pytest.raises(InvalidTag):
        corrupted.unseal()
