"""Bounded LRU+TTL analysis cache with memory budgets, single-flight loading, and bounded concurrency."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from concurrent.futures import Future
from dataclasses import dataclass, field as dataclass_field, fields, is_dataclass
import sys
import threading
import time
from types import ModuleType
from typing import Any, Callable

from .settings import (
    DEFAULT_CACHE_TTL_SECONDS,
    DEFAULT_PUBLIC_CACHE_MAX_BYTES,
    DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
    DEFAULT_PUBLIC_CACHE_MAX_ESTIMATE_OBJECTS,
)

_DEFAULT_TRAVERSAL_LIMIT = 100_000
_SCALAR_TYPES = (str, bytes, bytearray, memoryview, int, float, complex, bool, type(None))
_FAST_SCALAR_TYPES = frozenset((str, int, bool, float, bytes, type(None)))
_FAST_CONTAINER_TYPES = frozenset((list, tuple, set, frozenset))
_CONTAINER_TYPES = (list, tuple, set, frozenset)
_OPAQUE_NATIVE_INDEX_TYPES = frozenset({"IPIntervalIndex", "ReferenceGraphIndex"})
_OPAQUE_PYTHON_INDEX_TYPES = frozenset({"_PyIPIndex", "_PyReferenceGraph"})


@dataclass(slots=True)
class _CacheEntry:
    value: Any
    expires_at: float
    size_bytes: int
    derived: dict[str, Any] = dataclass_field(default_factory=dict)
    derived_bytes: int = 0
    derived_sizes: dict[str, int] = dataclass_field(default_factory=dict)


def _native_memory_plan(item_type: type) -> tuple[int, bool]:
    """Return (mode, skip_children) for a custom type.

    mode: 0 = none, 1 = call memory_usage_bytes().
    """
    if not item_type.__module__.startswith("fwmigrate."):
        return 0, False
    mem_fn = getattr(item_type, "memory_usage_bytes", None)
    if not callable(mem_fn):
        return 0, False
    type_name = item_type.__name__
    if type_name in _OPAQUE_NATIVE_INDEX_TYPES:
        # __sizeof__ already includes self.memory_usage_bytes(); skip _handle to avoid double-counting.
        return 0, True
    if type_name in _OPAQUE_PYTHON_INDEX_TYPES:
        return 1, True
    if item_type.__sizeof__ is object.__sizeof__:
        return 1, False
    return 0, True


_SKIP_SLOTS = frozenset({
    "__dict__",
    "__weakref__",
    "__pydantic_fields_set__",
    "__pydantic_private__",
})


def _type_slot_names(item_type: type) -> tuple[str, ...]:
    names: list[str] = []
    seen_names: set[str] = set()
    for cls in item_type.__mro__:
        slots = cls.__dict__.get("__slots__", ())
        if isinstance(slots, str):
            slots = (slots,)
        for name in slots:
            if name in _SKIP_SLOTS or name in seen_names:
                continue
            seen_names.add(name)
            names.append(name)
    return tuple(names)


def _estimate_size_with_stats(
    value: Any,
    limit_bytes: int,
    *,
    max_objects: int = _DEFAULT_TRAVERSAL_LIMIT,
) -> tuple[int, str | None, int, float]:
    """Estimate reachable Python + native memory with rejection reason, visited count, and elapsed ms."""
    started = time.perf_counter()
    seen: set[int] = set()
    seen_add = seen.add
    pending = [value]
    pending_pop = pending.pop
    pending_extend = pending.extend
    pending_append = pending.append
    total = 0
    getsizeof = sys.getsizeof
    scalar_types = _SCALAR_TYPES
    fast_scalars = _FAST_SCALAR_TYPES
    fast_containers = _FAST_CONTAINER_TYPES
    container_types = _CONTAINER_TYPES
    object_getattribute = object.__getattribute__
    # Per-call cache: (native_mode, skip_children, has_dict, slot_names, is_dc_fallback)
    type_plans: dict[type, tuple[int, bool, bool, tuple[str, ...], bool]] = {}

    while pending:
        item = pending_pop()
        item_id = id(item)
        if item_id in seen:
            continue
        seen_add(item_id)
        if len(seen) > max_objects:
            # An incomplete walk cannot justify caching the entry within budget.
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return limit_bytes + 1, "traversal_limit", len(seen), elapsed_ms
        try:
            total += getsizeof(item)
        except Exception:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return limit_bytes + 1, "byte_limit", len(seen), elapsed_ms
        if total > limit_bytes:
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return limit_bytes + 1, "byte_limit", len(seen), elapsed_ms

        item_type = type(item)
        if item_type in fast_scalars:
            continue
        if item_type is dict:
            pending_extend(item.keys())
            pending_extend(item.values())
            continue
        if item_type in fast_containers:
            pending_extend(item)
            continue
        if isinstance(item, scalar_types) or isinstance(item, (ModuleType, type)):
            continue

        plan = type_plans.get(item_type)
        if plan is None:
            native_mode, skip_children = _native_memory_plan(item_type)
            has_dict = False if skip_children else any("__dict__" in cls.__dict__ for cls in item_type.__mro__)
            slot_names = () if skip_children else _type_slot_names(item_type)
            dc_fallback = (
                not skip_children
                and not slot_names
                and not has_dict
                and is_dataclass(item_type)
            )
            plan = (native_mode, skip_children, has_dict, slot_names, dc_fallback)
            type_plans[item_type] = plan

        native_mode, skip_children, has_dict, slot_names, dc_fallback = plan
        if native_mode == 1:
            extra_bytes = max(0, int(item.memory_usage_bytes()))
            if extra_bytes:
                total += extra_bytes
                if total > limit_bytes:
                    elapsed_ms = (time.perf_counter() - started) * 1000.0
                    return limit_bytes + 1, "byte_limit", len(seen), elapsed_ms
        if skip_children:
            continue
        if isinstance(item, Mapping):
            pending_extend(item.keys())
            pending_extend(item.values())
            continue
        if isinstance(item, container_types):
            pending_extend(item)
            continue
        if has_dict:
            try:
                item_dict = object_getattribute(item, "__dict__")
            except AttributeError:
                item_dict = None
            if isinstance(item_dict, dict):
                pending_extend(item_dict.values())
        if slot_names:
            for name in slot_names:
                try:
                    pending_append(object_getattribute(item, name))
                except AttributeError:
                    pass
        elif dc_fallback:
            pending_extend(object_getattribute(item, field.name) for field in fields(item_type))
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return total, None, len(seen), elapsed_ms


def _estimate_size_bytes(
    value: Any,
    limit_bytes: int,
    *,
    max_objects: int = _DEFAULT_TRAVERSAL_LIMIT,
) -> int:
    """Estimate an object's reachable Python memory without unbounded traversal."""
    size_bytes, _reason, _visited, _elapsed_ms = _estimate_size_with_stats(
        value,
        limit_bytes,
        max_objects=max_objects,
    )
    return size_bytes


class AnalysisCache:
    """Bounded LRU+TTL analysis cache with byte limits, single-flight loading, and generation safety."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
        max_bytes: int = DEFAULT_PUBLIC_CACHE_MAX_BYTES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        max_concurrent_loads: int | None = None,
        max_estimate_objects: int = DEFAULT_PUBLIC_CACHE_MAX_ESTIMATE_OBJECTS,
        clock: Callable[[], float] = time.monotonic,
        protect_active: bool = False,
    ) -> None:
        if max_entries < 1 or max_bytes < 1 or ttl_seconds <= 0 or max_estimate_objects < 1:
            raise ValueError(
                "AnalysisCache max_entries, max_bytes, ttl_seconds, and max_estimate_objects must be positive"
            )
        if max_concurrent_loads is not None and max_concurrent_loads < 1:
            raise ValueError("AnalysisCache max_concurrent_loads must be positive")
        self._max_entries = int(max_entries)
        self._max_bytes = int(max_bytes)
        self._ttl_seconds = float(ttl_seconds)
        self._max_estimate_objects = int(max_estimate_objects)
        self._clock = clock
        self._protect_active = protect_active
        self._active_by_session: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._lock = threading.RLock()
        self._load_semaphore = (
            threading.BoundedSemaphore(int(max_concurrent_loads))
            if max_concurrent_loads is not None
            else None
        )
        self._entries: OrderedDict[tuple[str, str], _CacheEntry] = OrderedDict()
        self._inflight: dict[tuple[str, str], Future[Any]] = {}
        self._current_bytes = 0
        self._derived_cache_bytes = 0
        self._derived_lru: OrderedDict[tuple[tuple[str, str], str], None] = OrderedDict()
        self._derived_evictions = 0
        self._derived_admission_skips = 0
        self._generation = 0
        self._hits = 0
        self._misses = 0
        self._loads = 0
        self._load_errors = 0
        self._singleflight_waits = 0
        self._evictions = 0
        self._rejected_by_byte_limit = 0
        self._rejected_by_traversal_limit = 0
        self._estimation_time_ms = 0.0
        self._objects_visited = 0
        self._derived_cache_hits = 0

    def activate(self, session_id: str | None, vendor_id: str, source_digest: str) -> None:
        """Prefer the most recently authorized source per local session until its TTL expires."""
        if not self._protect_active or not session_id:
            return
        key = (vendor_id, source_digest)
        with self._lock:
            self._active_by_session.pop(session_id, None)
            self._prune_locked(self._clock())
            if key in self._entries:
                self._active_by_session[session_id] = key
                while len(self._active_by_session) > self._max_entries * 16:
                    self._active_by_session.popitem(last=False)

    def release_session(self, session_id: str | None) -> None:
        if session_id:
            with self._lock:
                self._active_by_session.pop(session_id, None)

    def _remove_locked(self, key: tuple[str, str]) -> _CacheEntry | None:
        entry = self._entries.pop(key, None)
        if entry is not None:
            self._invalidate_derived_flights_locked(key)
            for session in [session for session, active in self._active_by_session.items() if active == key]:
                self._active_by_session.pop(session, None)
            self._current_bytes -= entry.size_bytes
            self._derived_cache_bytes -= entry.derived_bytes
            for derived_key in entry.derived:
                self._derived_lru.pop((key, derived_key), None)
        return entry

    def _invalidate_derived_flights_locked(self, key: tuple[str, str]) -> bool:
        prefix = f"{key[1]}\0"
        invalidated = False
        for flight_key in tuple(self._inflight):
            if flight_key[0] == key[0] and flight_key[1].startswith(prefix):
                self._inflight.pop(flight_key, None)
                invalidated = True
        return invalidated

    def _evict_oldest_derived_locked(self) -> None:
        (key, derived_key), _ = self._derived_lru.popitem(last=False)
        entry = self._entries[key]
        size = entry.derived_sizes.pop(derived_key)
        del entry.derived[derived_key]
        entry.size_bytes -= size
        entry.derived_bytes -= size
        self._current_bytes -= size
        self._derived_cache_bytes -= size
        self._derived_evictions += 1

    def _make_derived_room_locked(self, incoming: int) -> bool:
        """Reclaim independently cached derived values, never core analyses."""
        core_bytes = self._current_bytes - self._derived_cache_bytes
        if core_bytes + incoming > self._max_bytes:
            return False
        while self._current_bytes + incoming > self._max_bytes and self._derived_lru:
            self._evict_oldest_derived_locked()
        return self._current_bytes + incoming <= self._max_bytes

    def _prune_locked(self, now: float, *, admitting: tuple[str, str] | None = None) -> None:
        expired = [key for key, entry in self._entries.items() if entry.expires_at <= now]
        for key in expired:
            self._remove_locked(key)
        self._evictions += len(expired)
        # Core admission may evict older cores, but reclaim derived data first.
        while self._current_bytes > self._max_bytes and self._derived_lru:
            self._evict_oldest_derived_locked()
        while len(self._entries) > self._max_entries or self._current_bytes > self._max_bytes:
            protected = set(self._active_by_session.values())
            # Never choose the just-admitted core merely because its session has
            # not had a chance to activate it. Prefer an older inactive core;
            # when all older cores are protected, the hard budget still wins.
            key = next((key for key in self._entries if key != admitting and key not in protected), None)
            if key is None:
                key = next((key for key in self._entries if key != admitting), None)
            if key is None:
                key = next(iter(self._entries))
            self._remove_locked(key)
            self._evictions += 1

    def _record_estimation_locked(
        self,
        rejection_reason: str | None,
        objects_visited: int,
        elapsed_ms: float,
    ) -> None:
        self._objects_visited += objects_visited
        self._estimation_time_ms += elapsed_ms
        if rejection_reason == "byte_limit":
            self._rejected_by_byte_limit += 1
        elif rejection_reason == "traversal_limit":
            self._rejected_by_traversal_limit += 1

    def _store_locked(
        self,
        key: tuple[str, str],
        value: Any,
        size_bytes: int,
        now: float,
        *,
        rejection_reason: str | None = None,
    ) -> None:
        self._invalidate_derived_flights_locked(key)
        self._remove_locked(key)
        if rejection_reason is not None or size_bytes > self._max_bytes:
            return
        self._entries[key] = _CacheEntry(value=value, expires_at=now + self._ttl_seconds, size_bytes=size_bytes)
        self._entries.move_to_end(key)
        self._current_bytes += size_bytes
        self._prune_locked(now, admitting=key)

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

    def get_for_prefetch(self, vendor_id: str, source_digest: str) -> Any | None:
        """Reuse only a resident core when speculative work has memory headroom."""
        key = (vendor_id, source_digest)
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            if self._current_bytes * 10 >= self._max_bytes * 9 or self._inflight:
                return None
            entry = self._entries.get(key)
            if entry is None:
                return None
            self._hits += 1
            entry.expires_at = now + self._ttl_seconds
            self._entries.move_to_end(key)
            return entry.value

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
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            entry = self._entries.get(key)
            if entry is not None and entry.value is value:
                entry.expires_at = now + self._ttl_seconds
                self._entries.move_to_end(key)
                return
        size_bytes, rejection_reason, objects_visited, elapsed_ms = _estimate_size_with_stats(
            value,
            self._max_bytes,
            max_objects=self._max_estimate_objects,
        )
        with self._lock:
            now = self._clock()
            self._record_estimation_locked(rejection_reason, objects_visited, elapsed_ms)
            self._store_locked(key, value, size_bytes, now, rejection_reason=rejection_reason)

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
            size_bytes, rejection_reason, objects_visited, elapsed_ms = _estimate_size_with_stats(
                value,
                self._max_bytes,
                max_objects=self._max_estimate_objects,
            )
        except BaseException as exc:
            with self._lock:
                self._load_errors += 1
                if self._inflight.get(key) is future:
                    del self._inflight[key]
            future.set_exception(exc)
            raise

        with self._lock:
            self._loads += 1
            self._record_estimation_locked(rejection_reason, objects_visited, elapsed_ms)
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
                        self._store_locked(
                            key,
                            value,
                            size_bytes,
                            now,
                            rejection_reason=rejection_reason,
                        )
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
                self._derived_cache_hits += 1
                self._entries.move_to_end(cache_key)
                entry.expires_at = self._clock() + self._ttl_seconds
                self._derived_lru.move_to_end((cache_key, derived_key))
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
            size_bytes, rejection_reason, objects_visited, elapsed_ms = _estimate_size_with_stats(
                value,
                self._max_bytes,
                max_objects=self._max_estimate_objects,
            )
        except BaseException as exc:
            with self._lock:
                if self._inflight.get(flight_key) is future:
                    del self._inflight[flight_key]
            future.set_exception(exc)
            raise

        with self._lock:
            self._record_estimation_locked(rejection_reason, objects_visited, elapsed_ms)
            current = self._entries.get(cache_key)
            if current is expected_entry and self._generation == generation:
                if rejection_reason is None and self._make_derived_room_locked(size_bytes):
                    current.derived[derived_key] = value
                    current.derived_sizes[derived_key] = size_bytes
                    current.size_bytes += size_bytes
                    current.derived_bytes += size_bytes
                    self._current_bytes += size_bytes
                    self._derived_cache_bytes += size_bytes
                    self._derived_lru[(cache_key, derived_key)] = None
                    current.expires_at = self._clock() + self._ttl_seconds
                    self._entries.move_to_end(cache_key)
                else:
                    self._derived_admission_skips += 1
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
            self._derived_cache_bytes = 0
            self._derived_lru.clear()
            self._active_by_session.clear()
            self._derived_evictions = 0
            self._derived_admission_skips = 0
            self._hits = self._misses = self._loads = self._load_errors = 0
            self._singleflight_waits = self._evictions = 0
            self._rejected_by_byte_limit = self._rejected_by_traversal_limit = 0
            self._estimation_time_ms = 0.0
            self._objects_visited = 0
            self._derived_cache_hits = 0

    def stats(self) -> dict[str, int | float]:
        with self._lock:
            self._prune_locked(self._clock())
            return {
                "entries": len(self._entries),
                "estimated_bytes": self._current_bytes,
                "max_entries": self._max_entries,
                "max_bytes": self._max_bytes,
                "max_estimate_objects": self._max_estimate_objects,
                "hits": self._hits,
                "misses": self._misses,
                "cache_hits": self._hits,
                "cache_misses": self._misses,
                "loads": self._loads,
                "load_errors": self._load_errors,
                "singleflight_waits": self._singleflight_waits,
                "evictions": self._evictions,
                "rejected_by_byte_limit": self._rejected_by_byte_limit,
                "rejected_by_traversal_limit": self._rejected_by_traversal_limit,
                "estimation_time_ms": round(self._estimation_time_ms, 3),
                "objects_visited": self._objects_visited,
                "derived_cache_hits": self._derived_cache_hits,
                "derived_cache_bytes": self._derived_cache_bytes,
                "core_cache_bytes": self._current_bytes - self._derived_cache_bytes,
                "active_core_entries": len(set(self._active_by_session.values())),
                "derived_evictions": self._derived_evictions,
                "derived_admission_skips": self._derived_admission_skips,
            }

    def __len__(self) -> int:
        with self._lock:
            self._prune_locked(self._clock())
            return len(self._entries)
