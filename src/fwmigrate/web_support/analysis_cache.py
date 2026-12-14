"""Bounded in-memory LRU+TTL cache and sealed RAM store for interactive source analysis."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Mapping
from concurrent.futures import Future
from dataclasses import dataclass, fields, is_dataclass
import os
import secrets
import sys
import threading
import time
from typing import Any, Callable
import zlib


DEFAULT_CACHE_TTL_SECONDS = 30 * 60
DEFAULT_PUBLIC_CACHE_MAX_ENTRIES = 16
DEFAULT_LOCAL_CACHE_MAX_ENTRIES = 4
DEFAULT_PUBLIC_CACHE_MAX_BYTES = 512 * 1024 * 1024
DEFAULT_LOCAL_CACHE_MAX_BYTES = 256 * 1024 * 1024
DEFAULT_PUBLIC_SOURCE_MAX_BYTES = 128 * 1024 * 1024
DEFAULT_LOCAL_SOURCE_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_SOURCE_SESSION_MAX_ENTRIES = 1024


def default_cache_max_entries(web_mode: str = "public") -> int:
    """Return a bounded entry cap tailored to hosted vs. local/desktop memory budgets."""
    is_desktop = bool(getattr(sys, "frozen", False) or web_mode == "local")
    return DEFAULT_LOCAL_CACHE_MAX_ENTRIES if is_desktop else DEFAULT_PUBLIC_CACHE_MAX_ENTRIES


def default_cache_max_bytes(web_mode: str = "public") -> int:
    """Return the approximate-analysis memory budget for this runtime."""
    is_desktop = bool(getattr(sys, "frozen", False) or web_mode == "local")
    return DEFAULT_LOCAL_CACHE_MAX_BYTES if is_desktop else DEFAULT_PUBLIC_CACHE_MAX_BYTES


def default_source_max_bytes(web_mode: str = "public") -> int:
    """Return the retained sealed-source memory budget for this runtime."""
    is_desktop = bool(getattr(sys, "frozen", False) or web_mode == "local")
    return DEFAULT_LOCAL_SOURCE_MAX_BYTES if is_desktop else DEFAULT_PUBLIC_SOURCE_MAX_BYTES


def _xor_bytes(data: bytes, key: bytes) -> bytes:
    """XOR-obfuscate compressed bytes with an ephemeral per-entry key."""
    if not data or not key:
        return data
    klen = len(key)
    full_key = (key * ((len(data) // klen) + 1))[: len(data)]
    return (int.from_bytes(data, "little") ^ int.from_bytes(full_key, "little")).to_bytes(len(data), "little")


@dataclass(frozen=True, slots=True)
class SealedPayload:
    """Compressed and XOR-sealed byte buffer; never holds plaintext directly."""

    ciphertext: bytes
    key: bytes

    @classmethod
    def seal(cls, plaintext: bytes) -> SealedPayload:
        key = secrets.token_bytes(32)
        compressed = zlib.compress(plaintext, level=1)
        return cls(ciphertext=_xor_bytes(compressed, key), key=key)

    def unseal(self) -> bytes:
        compressed = _xor_bytes(self.ciphertext, self.key)
        return zlib.decompress(compressed)


@dataclass(slots=True)
class _CacheEntry:
    value: Any
    expires_at: float
    size_bytes: int


def _estimate_size_bytes(value: Any, limit_bytes: int) -> int:
    """Estimate an object's reachable Python memory without unbounded traversal."""
    seen: set[int] = set()
    pending = [value]
    total = 0
    while pending:
        item = pending.pop()
        item_id = id(item)
        if item_id in seen:
            continue
        seen.add(item_id)
        if len(seen) > 100_000:
            return limit_bytes + 1
        try:
            total += sys.getsizeof(item)
        except Exception:
            return limit_bytes + 1
        if total > limit_bytes:
            return limit_bytes + 1
        if isinstance(item, (str, bytes, bytearray, memoryview, int, float, complex, bool, type(None))):
            continue
        if isinstance(item, Mapping):
            pending.extend(item.keys())
            pending.extend(item.values())
            continue
        if isinstance(item, (list, tuple, set, frozenset)):
            pending.extend(item)
            continue
        if is_dataclass(item) and not isinstance(item, type):
            pending.extend(getattr(item, field.name) for field in fields(item))
        try:
            pending.extend(vars(item).values())
        except TypeError:
            pass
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
    """Bounded LRU+TTL analysis cache with byte limits and single-flight loading."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
        max_bytes: int = DEFAULT_PUBLIC_CACHE_MAX_BYTES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_entries < 1 or max_bytes < 1 or ttl_seconds <= 0:
            raise ValueError("AnalysisCache max_entries, max_bytes, and ttl_seconds must be positive")
        self._max_entries = int(max_entries)
        self._max_bytes = int(max_bytes)
        self._ttl_seconds = float(ttl_seconds)
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: OrderedDict[tuple[str, str], _CacheEntry] = OrderedDict()
        self._inflight: dict[tuple[str, str], Future[Any]] = {}
        self._current_bytes = 0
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
        self._remove_locked(key)
        if size_bytes > self._max_bytes:
            return
        self._entries[key] = _CacheEntry(value=value, expires_at=now + self._ttl_seconds, size_bytes=size_bytes)
        self._entries.move_to_end(key)
        self._current_bytes += size_bytes
        self._prune_locked(now)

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

        if not owner:
            return future.result()

        try:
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
                # An explicit eviction or clear invalidated this flight while it loaded.
                result = value
        future.set_result(result)
        return result

    def evict(self, vendor_id: str, source_digest: str) -> bool:
        with self._lock:
            key = (vendor_id, source_digest)
            removed = self._remove_locked(key) is not None
            invalidated_flight = self._inflight.pop(key, None) is not None
            return removed or invalidated_flight

    def clear(self) -> None:
        with self._lock:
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


class SealedSourceStore:
    """Bounded in-memory store holding compressed, XOR-sealed UTF-8 source text."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
        max_bytes: int = DEFAULT_PUBLIC_SOURCE_MAX_BYTES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._cache = AnalysisCache(
            max_entries=max_entries,
            max_bytes=max_bytes,
            ttl_seconds=ttl_seconds,
            clock=clock,
        )

    def put_text(self, vendor_id: str, source_digest: str, text: str) -> None:
        self._cache.put(vendor_id, source_digest, SealedPayload.seal(text.encode("utf-8")))

    def put_bytes(self, vendor_id: str, source_digest: str, raw_utf8: bytes) -> None:
        self._cache.put(vendor_id, source_digest, SealedPayload.seal(raw_utf8))

    def get_text(self, vendor_id: str, source_digest: str) -> str | None:
        sealed = self._cache.get(vendor_id, source_digest)
        if sealed is None:
            return None
        return sealed.unseal().decode("utf-8")

    def evict(self, vendor_id: str, source_digest: str) -> bool:
        return self._cache.evict(vendor_id, source_digest)

    def clear(self) -> None:
        self._cache.clear()

    def __len__(self) -> int:
        return len(self._cache)


class SourceSessionStore:
    """Bounded TTL index that authorizes a browser session to reuse source digests."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_SOURCE_SESSION_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_entries < 1 or ttl_seconds <= 0:
            raise ValueError("SourceSessionStore max_entries and ttl_seconds must be positive")
        self._max_entries = int(max_entries)
        self._ttl_seconds = float(ttl_seconds)
        self._clock = clock
        self._lock = threading.RLock()
        self._entries: OrderedDict[tuple[str, str, str], float] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        expired = [key for key, expires_at in self._entries.items() if expires_at <= now]
        for key in expired:
            self._entries.pop(key, None)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def register(self, session_id: str | None, vendor_id: str, source_digest: str) -> None:
        if not session_id:
            return
        key = (session_id, vendor_id, source_digest)
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            self._entries[key] = now + self._ttl_seconds
            self._entries.move_to_end(key)
            self._prune_locked(now)

    def authorize(self, session_id: str | None, vendor_id: str, source_digest: str) -> bool:
        if not session_id:
            return False
        key = (session_id, vendor_id, source_digest)
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            if key not in self._entries:
                return False
            self._entries[key] = now + self._ttl_seconds
            self._entries.move_to_end(key)
            return True

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            for key in [key for key in self._entries if key[0] == session_id]:
                self._entries.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            self._prune_locked(self._clock())
            return len(self._entries)


def cache_settings_from_app(app: Any) -> tuple[int, float]:
    """Resolve bounded cache limits from Flask config or environment."""
    web_mode = str(app.config.get("WEB_MODE", "public"))
    default_max = default_cache_max_entries(web_mode)
    raw_max = app.config.get("ANALYSIS_CACHE_MAX_ENTRIES", os.environ.get("FWMIGRATE_ANALYSIS_CACHE_MAX_ENTRIES", default_max))
    raw_ttl = app.config.get("ANALYSIS_CACHE_TTL_SECONDS", os.environ.get("FWMIGRATE_ANALYSIS_CACHE_TTL_SECONDS", DEFAULT_CACHE_TTL_SECONDS))
    return int(raw_max), float(raw_ttl)


def cache_byte_limits_from_app(app: Any) -> tuple[int, int]:
    """Resolve separate approximate memory budgets for analyses and sealed source bytes."""
    web_mode = str(app.config.get("WEB_MODE", "public"))
    analysis_default = default_cache_max_bytes(web_mode)
    source_default = default_source_max_bytes(web_mode)
    raw_analysis = app.config.get(
        "ANALYSIS_CACHE_MAX_BYTES",
        os.environ.get("FWMIGRATE_ANALYSIS_CACHE_MAX_BYTES", analysis_default),
    )
    raw_source = app.config.get(
        "SEALED_SOURCE_MAX_BYTES",
        os.environ.get("FWMIGRATE_SEALED_SOURCE_MAX_BYTES", source_default),
    )
    return int(raw_analysis), int(raw_source)
