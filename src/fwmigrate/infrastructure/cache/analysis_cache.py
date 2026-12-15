"""Bounded LRU+TTL analysis cache with memory budgets, single-flight loading, and bounded concurrency."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from concurrent.futures import Future
from dataclasses import dataclass, field as dataclass_field, fields, is_dataclass
import sys
import threading
import time
from typing import Any, Callable

from .settings import (
    DEFAULT_CACHE_TTL_SECONDS,
    DEFAULT_PUBLIC_CACHE_MAX_BYTES,
    DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
)


@dataclass(slots=True)
class _CacheEntry:
    value: Any
    expires_at: float
    size_bytes: int
    derived: dict[str, Any] = dataclass_field(default_factory=dict)


def _estimate_size_bytes(value: Any, limit_bytes: int) -> int:
    """Estimate an object's reachable Python memory without unbounded traversal."""
    seen: set[int] = set()
    pending = [value]
    total = 0
    getsizeof = sys.getsizeof
    scalar_types = (str, bytes, bytearray, memoryview, int, float, complex, bool, type(None))
    container_types = (list, tuple, set, frozenset)
    while pending:
        item = pending.pop()
        item_id = id(item)
        if item_id in seen:
            continue
        seen.add(item_id)
        if len(seen) > 100_000:
            # An incomplete walk cannot justify caching the entry within budget.
            return limit_bytes + 1
        try:
            total += getsizeof(item)
        except Exception:
            return limit_bytes + 1
        if total > limit_bytes:
            return limit_bytes + 1
        if isinstance(item, scalar_types):
            continue
        if isinstance(item, Mapping):
            pending.extend(item.keys())
            pending.extend(item.values())
            continue
        if isinstance(item, container_types):
            pending.extend(item)
            continue
        try:
            pending.extend(vars(item).values())
        except TypeError:
            if is_dataclass(item) and not isinstance(item, type):
                pending.extend(getattr(item, field.name) for field in fields(item))
        slots = getattr(type(item), "__slots__", ())
        if isinstance(slots, str):
            slots = (slots,)
        for name in slots:
            if name in {"__dict__", "__weakref__"}:
                continue
            try:
                pending.append(getattr(item, name))
            except AttributeError:
                pass
    return total


class AnalysisCache:
    """Bounded LRU+TTL analysis cache with byte limits, single-flight loading, and generation safety."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
        max_bytes: int = DEFAULT_PUBLIC_CACHE_MAX_BYTES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        max_concurrent_loads: int | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_entries < 1 or max_bytes < 1 or ttl_seconds <= 0:
            raise ValueError("AnalysisCache max_entries, max_bytes, and ttl_seconds must be positive")
        if max_concurrent_loads is not None and max_concurrent_loads < 1:
            raise ValueError("AnalysisCache max_concurrent_loads must be positive")
        self._max_entries = int(max_entries)
        self._max_bytes = int(max_bytes)
        self._ttl_seconds = float(ttl_seconds)
        self._clock = clock
        self._lock = threading.RLock()
        self._load_semaphore = (
            threading.BoundedSemaphore(int(max_concurrent_loads))
            if max_concurrent_loads is not None
            else None
        )
        self._entries: OrderedDict[tuple[str, str], _CacheEntry] = OrderedDict()
        self._inflight: dict[tuple[str, str], Future[Any]] = {}
        self._current_bytes = 0
        self._generation = 0
        self._hits = 0
        self._misses = 0
        self._loads = 0
        self._load_errors = 0
        self._singleflight_waits = 0
        self._evictions = 0

    def _remove_locked(self, key: tuple[str, str]) -> _CacheEntry | None:
        entry = self._entries.pop(key, None)
        if entry is not None:
            self._current_bytes -= entry.size_bytes
        return entry

    def _invalidate_derived_flights_locked(self, key: tuple[str, str]) -> bool:
        prefix = f"{key[1]}\0"
        invalidated = False
        for flight_key in tuple(self._inflight):
            if flight_key[0] == key[0] and flight_key[1].startswith(prefix):
                self._inflight.pop(flight_key, None)
                invalidated = True
        return invalidated

    def _prune_locked(self, now: float) -> None:
        expired = [key for key, entry in self._entries.items() if entry.expires_at <= now]
        for key in expired:
            self._remove_locked(key)
        self._evictions += len(expired)
        while len(self._entries) > self._max_entries or self._current_bytes > self._max_bytes:
            key, entry = self._entries.popitem(last=False)
            del key
            self._current_bytes -= entry.size_bytes
            self._evictions += 1

    def _store_locked(self, key: tuple[str, str], value: Any, size_bytes: int, now: float) -> None:
        self._invalidate_derived_flights_locked(key)
        self._remove_locked(key)
        if size_bytes > self._max_bytes:
            return
        self._entries[key] = _CacheEntry(value=value, expires_at=now + self._ttl_seconds, size_bytes=size_bytes)
        self._entries.move_to_end(key)
        self._current_bytes += size_bytes
        self._prune_locked(now)

    def has_valid(self, vendor_id: str, source_digest: str, *, touch: bool = False) -> bool:
        """Return whether a non-expired entry exists without inflating hit/miss stats."""
        key = (vendor_id, source_digest)
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is None:
                return False
            if touch:
                entry.expires_at = now + self._ttl_seconds
                self._entries.move_to_end(key)
            return True

    def get(self, vendor_id: str, source_digest: str) -> Any | None:
        key = (vendor_id, source_digest)
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is None:
                self._misses += 1
                return None
            self._hits += 1
            entry.expires_at = now + self._ttl_seconds
            self._entries.move_to_end(key)
            return entry.value

    def put(self, vendor_id: str, source_digest: str, value: Any) -> None:
        key = (vendor_id, source_digest)
        size_bytes = _estimate_size_bytes(value, self._max_bytes)
        with self._lock:
            now = self._clock()
            self._store_locked(key, value, size_bytes, now)

    def get_or_load(self, vendor_id: str, source_digest: str, loader: Callable[[], Any]) -> Any:
        key = (vendor_id, source_digest)
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is not None:
                self._hits += 1
                entry.expires_at = now + self._ttl_seconds
                self._entries.move_to_end(key)
                return entry.value

            self._misses += 1
            future = self._inflight.get(key)
            if future is not None:
                self._singleflight_waits += 1
                owner = False
            else:
                future = Future()
                self._inflight[key] = future
                owner = True
                flight_generation = self._generation

        if not owner:
            return future.result()

        try:
            if self._load_semaphore is not None:
                with self._load_semaphore:
                    value = loader()
            else:
                value = loader()
            size_bytes = _estimate_size_bytes(value, self._max_bytes)
        except BaseException as exc:
            with self._lock:
                self._load_errors += 1
                if self._inflight.get(key) is future:
                    del self._inflight[key]
            future.set_exception(exc)
            raise

        with self._lock:
            self._loads += 1
            if self._inflight.get(key) is future:
                del self._inflight[key]
                if self._generation == flight_generation:
                    now = self._clock()
                    cached_entry = self._entries.get(key)
                    if cached_entry is not None and cached_entry.expires_at > now:
                        cached_entry.expires_at = now + self._ttl_seconds
                        self._entries.move_to_end(key)
                        result = cached_entry.value
                    else:
                        self._store_locked(key, value, size_bytes, now)
                        result = value
                else:
                    # Cache was cleared while this flight was in progress; do not publish stale entry.
                    result = value
            else:
                # An explicit eviction or clear invalidated this flight while it loaded.
                result = value
        future.set_result(result)
        return result

    def get_or_build_derived(
        self,
        vendor_id: str,
        source_digest: str,
        derived_key: str,
        builder: Callable[[], Any],
    ) -> Any:
        """Build a single-flight derived value attached to a live analysis entry."""
        cache_key = (vendor_id, source_digest)
        flight_key = (vendor_id, f"{source_digest}\0{derived_key}")
        should_wait = False
        with self._lock:
            self._prune_locked(self._clock())
            entry = self._entries.get(cache_key)
            if entry is None:
                expected_entry = None
                generation = self._generation
                future = None
            elif derived_key in entry.derived:
                self._hits += 1
                self._entries.move_to_end(cache_key)
                return entry.derived[derived_key]
            else:
                expected_entry = entry
                generation = self._generation
                future = self._inflight.get(flight_key)
                if future is None:
                    future = Future()
                    self._inflight[flight_key] = future
                else:
                    self._singleflight_waits += 1
                    should_wait = True

        if should_wait:
            return future.result()

        if expected_entry is None:
            # Uncached analyses do not retain derived data outside their lifetime.
            return builder()

        try:
            value = builder()
            size_bytes = _estimate_size_bytes(value, self._max_bytes)
        except BaseException as exc:
            with self._lock:
                if self._inflight.get(flight_key) is future:
                    del self._inflight[flight_key]
            future.set_exception(exc)
            raise

        with self._lock:
            current = self._entries.get(cache_key)
            if (current is expected_entry and self._generation == generation
                    and size_bytes <= self._max_bytes):
                current.derived[derived_key] = value
                current.size_bytes += size_bytes
                self._current_bytes += size_bytes
                self._prune_locked(self._clock())
            if self._inflight.get(flight_key) is future:
                del self._inflight[flight_key]
        future.set_result(value)
        return value

    def evict(self, vendor_id: str, source_digest: str) -> bool:
        with self._lock:
            key = (vendor_id, source_digest)
            removed = self._remove_locked(key) is not None
            invalidated_flight = self._inflight.pop(key, None) is not None
            invalidated_flight |= self._invalidate_derived_flights_locked(key)
            return removed or invalidated_flight

    def clear(self) -> None:
        with self._lock:
            self._generation += 1
            self._entries.clear()
            self._inflight.clear()
            self._current_bytes = 0
            self._hits = self._misses = self._loads = self._load_errors = 0
            self._singleflight_waits = self._evictions = 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            self._prune_locked(self._clock())
            return {
                "entries": len(self._entries),
                "estimated_bytes": self._current_bytes,
                "max_entries": self._max_entries,
                "max_bytes": self._max_bytes,
                "hits": self._hits,
                "misses": self._misses,
                "loads": self._loads,
                "load_errors": self._load_errors,
                "singleflight_waits": self._singleflight_waits,
                "evictions": self._evictions,
            }

    def __len__(self) -> int:
        with self._lock:
            self._prune_locked(self._clock())
            return len(self._entries)
