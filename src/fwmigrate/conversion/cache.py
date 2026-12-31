"""Bounded, session-isolated, in-memory conversion cache.

L1 (source analysis and indexes) is reused directly from AnalysisCache.
The unit cache stores actual converted and validated UnitResult entries by unit fingerprint.
The output cache stores retained ConversionSession objects and final ConversionOutput bytes.
No Redis, SQLite, disk persistence, or external cache infrastructure is used.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, fields, is_dataclass
from sys import getsizeof
from threading import RLock
import time
from typing import Any, Callable

from fwmigrate.storage.lifecycle import SESSION_IDLE_TTL_SECONDS, is_expired, refresh_expiry

from .contracts import ConversionSession

DEFAULT_MAX_SESSIONS = 16
DEFAULT_MAX_UNIT_ENTRIES = 512
DEFAULT_MAX_BYTES = 128 * 1024 * 1024
DEFAULT_TTL_SECONDS = SESSION_IDLE_TTL_SECONDS


def _approx_size(value: Any) -> int:
    seen: set[int] = set()
    stack = [value]
    total = 0
    while stack:
        item = stack.pop()
        ident = id(item)
        if ident in seen:
            continue
        seen.add(ident)
        total += getsizeof(item)
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, (list, tuple, set, frozenset)):
            stack.extend(item)
        elif is_dataclass(item) and not isinstance(item, type):
            stack.extend(getattr(item, field.name) for field in fields(item))
    return total


@dataclass(slots=True)
class CacheStats:
    l3_hits: int = 0
    l3_misses: int = 0
    l4_hits: int = 0
    evictions: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "l3_hits": self.l3_hits,
            "l3_misses": self.l3_misses,
            "l4_hits": self.l4_hits,
            "evictions": self.evictions,
        }


@dataclass(slots=True)
class _TimedEntry:
    value: Any
    expires_at: float
    size_bytes: int
    session_id: str | None = None
    pair_id: str | None = None
    source_digest: str | None = None
    family: str | None = None


class ConversionCache:
    """Thread-safe bounded LRU+TTL+byte-budget in-memory cache for units and output."""

    def __init__(
        self,
        *,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        max_unit_entries: int = DEFAULT_MAX_UNIT_ENTRIES,
        max_bytes: int = DEFAULT_MAX_BYTES,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._max_sessions = max(1, int(max_sessions))
        self._max_unit_entries = max(1, int(max_unit_entries))
        self._max_bytes = max(1024, int(max_bytes))
        self._ttl_seconds = float(ttl_seconds)
        self._clock = clock
        self._lock = RLock()
        self._units: OrderedDict[str, _TimedEntry] = OrderedDict()
        self._assembled: OrderedDict[str, _TimedEntry] = OrderedDict()
        self._sessions: OrderedDict[str, ConversionSession] = OrderedDict()
        self._session_expires: dict[str, float] = {}
        self._session_sizes: dict[str, int] = {}
        self._unit_bytes = 0
        self._assembled_bytes = 0
        self._generation = 0
        self.stats = CacheStats()

    def next_generation(self) -> int:
        """Identify a newly computed unit for this cache's lifetime."""
        with self._lock:
            self._generation += 1
            return self._generation

    def _now(self) -> float:
        return self._clock()

    def _prune_expired_units(self, now: float) -> None:
        for k in [k for k, v in self._units.items() if is_expired(v.expires_at, now)]:
            removed = self._units.pop(k)
            self._unit_bytes -= removed.size_bytes
            self.stats.evictions += 1

    def _prune_sessions(self, now: float) -> None:
        for k in [k for k, exp in self._session_expires.items() if is_expired(exp, now)]:
            self._sessions.pop(k, None)
            self._session_expires.pop(k, None)
            self._session_sizes.pop(k, None)
            self.stats.evictions += 1

    # --- L3: Real converted & validated unit cache ---
    def get_unit(self, key: str) -> Any | None:
        with self._lock:
            now = self._now()
            entry = self._units.get(key)
            if entry is None:
                self.stats.l3_misses += 1
                return None
            if now >= entry.expires_at:
                removed = self._units.pop(key)
                self._unit_bytes -= removed.size_bytes
                self.stats.evictions += 1
                self.stats.l3_misses += 1
                return None
            self._units.move_to_end(key)
            self.stats.l3_hits += 1
            return entry.value

    def _enforce_byte_budget(self) -> None:
        while (self._unit_bytes + self._assembled_bytes + sum(self._session_sizes.values())) > self._max_bytes and self._assembled:
            _, evicted = self._assembled.popitem(last=False)
            self._assembled_bytes -= evicted.size_bytes
            self.stats.evictions += 1
        while (self._unit_bytes + self._assembled_bytes + sum(self._session_sizes.values())) > self._max_bytes and self._units:
            _, evicted = self._units.popitem(last=False)
            self._unit_bytes -= evicted.size_bytes
            self.stats.evictions += 1

        while (self._unit_bytes + self._assembled_bytes + sum(self._session_sizes.values())) > self._max_bytes and self._sessions:
            key, _ = self._sessions.popitem(last=False)
            self._session_expires.pop(key, None)
            self._session_sizes.pop(key, None)
            self.stats.evictions += 1

    def put_unit(
        self,
        key: str,
        value: Any,
        *,
        session_id: str | None = None,
        pair_id: str | None = None,
        source_digest: str | None = None,
        family: str | None = None,
    ) -> None:
        size = _approx_size(value)
        with self._lock:
            now = self._now()
            self._prune_expired_units(now)
            if key in self._units:
                self._unit_bytes -= self._units[key].size_bytes
            self._units[key] = _TimedEntry(
                value=value,
                expires_at=now + self._ttl_seconds,
                size_bytes=size,
                session_id=session_id,
                pair_id=pair_id,
                source_digest=source_digest,
                family=family,
            )
            self._unit_bytes += size
            self._units.move_to_end(key)
            while len(self._units) > self._max_unit_entries and self._units:
                _, evicted = self._units.popitem(last=False)
                self._unit_bytes -= evicted.size_bytes
                self.stats.evictions += 1
            self._enforce_byte_budget()

    def unit_count(self) -> int:
        with self._lock:
            self._prune_expired_units(self._now())
            return len(self._units)

    def _prune_expired_assembled(self, now: float) -> None:
        for k in [k for k, v in self._assembled.items() if now >= v.expires_at]:
            removed = self._assembled.pop(k)
            self._assembled_bytes -= removed.size_bytes
            self.stats.evictions += 1

    # --- L4: Retained assembled output & session store ---
    def get_assembled(self, key: str) -> Any | None:
        with self._lock:
            now = self._now()
            entry = self._assembled.get(key)
            if entry is None:
                return None
            if now >= entry.expires_at:
                removed = self._assembled.pop(key)
                self._assembled_bytes -= removed.size_bytes
                self.stats.evictions += 1
                return None
            self._assembled.move_to_end(key)
            self.stats.l4_hits += 1
            return entry.value

    def put_assembled(self, key: str, value: Any, *, session_id: str | None = None) -> None:
        size = _approx_size(value)
        with self._lock:
            now = self._now()
            self._prune_expired_assembled(now)
            if key in self._assembled:
                self._assembled_bytes -= self._assembled[key].size_bytes
            self._assembled[key] = _TimedEntry(
                value=value,
                expires_at=now + self._ttl_seconds,
                size_bytes=size,
                session_id=session_id,
            )
            self._assembled_bytes += size
            self._assembled.move_to_end(key)
            while len(self._assembled) > self._max_sessions * 2 and self._assembled:
                _, evicted = self._assembled.popitem(last=False)
                self._assembled_bytes -= evicted.size_bytes
                self.stats.evictions += 1
            self._enforce_byte_budget()

    def get_session(self, conversion_id: str, *, session_id: str | None = None) -> ConversionSession | None:
        with self._lock:
            now = self._now()
            conv = self._sessions.get(conversion_id)
            if conv is None:
                return None
            exp = self._session_expires.get(conversion_id, 0.0)
            if now >= exp:
                self._sessions.pop(conversion_id, None)
                self._session_expires.pop(conversion_id, None)
                self._session_sizes.pop(conversion_id, None)
                self.stats.evictions += 1
                return None
            if conv.session_id is not None and session_id != conv.session_id:
                return None
            if session_id is not None and conv.session_id != session_id:
                return None
            self._session_expires[conversion_id] = refresh_expiry(now, self._ttl_seconds)
            self._sessions.move_to_end(conversion_id)
            self.stats.l4_hits += 1
            return conv

    def touch_session(self, session_id: str) -> int:
        """Extend idle expiry for live conversion entries owned by session_id."""
        if not session_id:
            return 0
        with self._lock:
            now = self._now()
            self._prune_sessions(now)
            self._prune_expired_units(now)
            self._prune_expired_assembled(now)
            deadline = refresh_expiry(now, self._ttl_seconds)
            touched = 0
            for cid, conv in self._sessions.items():
                if conv.session_id == session_id:
                    self._session_expires[cid] = deadline
                    touched += 1
            for entry in self._units.values():
                if entry.session_id == session_id:
                    entry.expires_at = deadline
                    touched += 1
            for entry in self._assembled.values():
                if entry.session_id == session_id:
                    entry.expires_at = deadline
                    touched += 1
            return touched

    def prune_expired(self) -> int:
        """Reclaim expired sessions, units, and assembled outputs."""
        with self._lock:
            before = self.stats.evictions
            now = self._now()
            self._prune_sessions(now)
            self._prune_expired_units(now)
            self._prune_expired_assembled(now)
            return self.stats.evictions - before

    def put_session(self, conv: ConversionSession) -> bool:
        # Reject an oversized replacement before evicting the previous revision.
        size = _approx_size(conv)
        if size > self._max_bytes:
            return False
        with self._lock:
            now = self._now()
            self._prune_sessions(now)
            self._sessions[conv.conversion_id] = conv
            self._session_sizes[conv.conversion_id] = size
            self._session_expires[conv.conversion_id] = now + self._ttl_seconds
            self._sessions.move_to_end(conv.conversion_id)
            while len(self._sessions) > self._max_sessions:
                old_id, _ = self._sessions.popitem(last=False)
                self._session_expires.pop(old_id, None)
                self._session_sizes.pop(old_id, None)
                self.stats.evictions += 1
            self._enforce_byte_budget()
            return conv.conversion_id in self._sessions

    def delete_session(self, conversion_id: str, *, session_id: str | None = None) -> bool:
        with self._lock:
            conv = self._sessions.get(conversion_id)
            if conv is None:
                return False
            if conv.session_id is not None and session_id != conv.session_id:
                return False
            self._sessions.pop(conversion_id, None)
            self._session_expires.pop(conversion_id, None)
            self._session_sizes.pop(conversion_id, None)
            return True

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            for k in [k for k, v in self._sessions.items() if v.session_id == session_id]:
                self._sessions.pop(k, None)
                self._session_expires.pop(k, None)
                self._session_sizes.pop(k, None)
            for k in [k for k, v in self._units.items() if v.session_id == session_id]:
                removed = self._units.pop(k)
                self._unit_bytes -= removed.size_bytes
            for k in [k for k, v in self._assembled.items() if v.session_id == session_id]:
                removed = self._assembled.pop(k)
                self._assembled_bytes -= removed.size_bytes

    def clear_all(self) -> None:
        with self._lock:
            self._units.clear()
            self._assembled.clear()
            self._unit_bytes = 0
            self._assembled_bytes = 0
            self._sessions.clear()
            self._session_expires.clear()
            self._session_sizes.clear()

    def approx_bytes(self) -> int:
        with self._lock:
            return self._unit_bytes + self._assembled_bytes + sum(self._session_sizes.values())

    def session_count(self) -> int:
        with self._lock:
            self._prune_sessions(self._now())
            return len(self._sessions)


__all__ = [
    "CacheStats",
    "ConversionCache",
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_SESSIONS",
    "DEFAULT_MAX_UNIT_ENTRIES",
    "DEFAULT_TTL_SECONDS",
]
