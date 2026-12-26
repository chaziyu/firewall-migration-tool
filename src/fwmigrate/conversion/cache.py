"""Bounded, session-isolated, in-memory conversion cache (L2, L3, L4).

L1 (source analysis and indexes) is reused directly from AnalysisCache.
No Redis, SQLite, disk persistence, or external cache infrastructure is used.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from threading import RLock
import time
from typing import Any

from .contracts import ConversionSession

DEFAULT_MAX_SESSIONS = 16
DEFAULT_MAX_SCOPE_ENTRIES = 64
DEFAULT_MAX_UNIT_ENTRIES = 512
DEFAULT_TTL_SECONDS = 1800.0


@dataclass(slots=True)
class CacheStats:
    l2_hits: int = 0
    l2_misses: int = 0
    l3_hits: int = 0
    l3_misses: int = 0
    l4_hits: int = 0
    evictions: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "l2_hits": self.l2_hits,
            "l2_misses": self.l2_misses,
            "l3_hits": self.l3_hits,
            "l3_misses": self.l3_misses,
            "l4_hits": self.l4_hits,
            "evictions": self.evictions,
        }


@dataclass(slots=True)
class _TimedEntry:
    value: Any
    expires_at: float
    session_id: str | None = None
    pair_id: str | None = None
    source_digest: str | None = None
    family: str | None = None


class ConversionCache:
    """Thread-safe bounded LRU+TTL in-memory cache for conversion layers L2-L4."""

    def __init__(
        self,
        *,
        max_sessions: int = DEFAULT_MAX_SESSIONS,
        max_scope_entries: int = DEFAULT_MAX_SCOPE_ENTRIES,
        max_unit_entries: int = DEFAULT_MAX_UNIT_ENTRIES,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
    ) -> None:
        self._max_sessions = max(1, int(max_sessions))
        self._max_scope_entries = max(1, int(max_scope_entries))
        self._max_unit_entries = max(1, int(max_unit_entries))
        self._ttl_seconds = float(ttl_seconds)
        self._lock = RLock()
        self._scope: OrderedDict[str, _TimedEntry] = OrderedDict()
        self._units: OrderedDict[str, _TimedEntry] = OrderedDict()
        self._sessions: OrderedDict[str, ConversionSession] = OrderedDict()
        self._session_expires: dict[str, float] = {}
        self.stats = CacheStats()

    def _now(self) -> float:
        return time.monotonic()

    def _prune_expired(self, store: OrderedDict[str, _TimedEntry], now: float) -> None:
        expired = [k for k, v in store.items() if now >= v.expires_at]
        for k in expired:
            del store[k]
            self.stats.evictions += 1

    def _prune_sessions(self, now: float) -> None:
        expired = [k for k, exp in self._session_expires.items() if now >= exp]
        for k in expired:
            self._sessions.pop(k, None)
            self._session_expires.pop(k, None)
            self.stats.evictions += 1

    # --- L2: Scope cache ---
    def get_scope(self, key: str) -> Any | None:
        with self._lock:
            now = self._now()
            entry = self._scope.get(key)
            if entry is None:
                self.stats.l2_misses += 1
                return None
            if now >= entry.expires_at:
                del self._scope[key]
                self.stats.evictions += 1
                self.stats.l2_misses += 1
                return None
            self._scope.move_to_end(key)
            self.stats.l2_hits += 1
            return entry.value

    def put_scope(self, key: str, value: Any, *, session_id: str | None = None) -> None:
        with self._lock:
            now = self._now()
            self._prune_expired(self._scope, now)
            self._scope[key] = _TimedEntry(
                value=value,
                expires_at=now + self._ttl_seconds,
                session_id=session_id,
            )
            self._scope.move_to_end(key)
            while len(self._scope) > self._max_scope_entries:
                self._scope.popitem(last=False)
                self.stats.evictions += 1

    # --- L3: Unit / family conversion cache ---
    def get_unit(self, key: str) -> Any | None:
        with self._lock:
            now = self._now()
            entry = self._units.get(key)
            if entry is None:
                self.stats.l3_misses += 1
                return None
            if now >= entry.expires_at:
                del self._units[key]
                self.stats.evictions += 1
                self.stats.l3_misses += 1
                return None
            self._units.move_to_end(key)
            self.stats.l3_hits += 1
            return entry.value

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
        with self._lock:
            now = self._now()
            self._prune_expired(self._units, now)
            self._units[key] = _TimedEntry(
                value=value,
                expires_at=now + self._ttl_seconds,
                session_id=session_id,
                pair_id=pair_id,
                source_digest=source_digest,
                family=family,
            )
            self._units.move_to_end(key)
            while len(self._units) > self._max_unit_entries:
                self._units.popitem(last=False)
                self.stats.evictions += 1

    def invalidate_units(
        self,
        *,
        session_id: str | None = None,
        pair_id: str | None = None,
        source_digest: str | None = None,
        families: frozenset[str] | None = None,
    ) -> int:
        with self._lock:
            removed = 0
            keys = list(self._units.keys())
            for key in keys:
                entry = self._units[key]
                if session_id is not None and entry.session_id != session_id:
                    continue
                if pair_id is not None and entry.pair_id != pair_id:
                    continue
                if source_digest is not None and entry.source_digest != source_digest:
                    continue
                if families is not None and entry.family not in families:
                    continue
                del self._units[key]
                removed += 1
            return removed

    # --- L4: Session & assembled output store ---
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
                self.stats.evictions += 1
                return None
            if session_id is not None and conv.session_id != session_id:
                return None
            if conv.session_id is not None and session_id != conv.session_id:
                return None
            self._sessions.move_to_end(conversion_id)
            self.stats.l4_hits += 1
            return conv

    def put_session(self, conv: ConversionSession) -> None:
        with self._lock:
            now = self._now()
            self._prune_sessions(now)
            self._sessions[conv.conversion_id] = conv
            self._session_expires[conv.conversion_id] = now + self._ttl_seconds
            self._sessions.move_to_end(conv.conversion_id)
            while len(self._sessions) > self._max_sessions:
                old_id, _ = self._sessions.popitem(last=False)
                self._session_expires.pop(old_id, None)
                self.stats.evictions += 1

    def delete_session(self, conversion_id: str, *, session_id: str | None = None) -> bool:
        with self._lock:
            conv = self._sessions.get(conversion_id)
            if conv is None:
                return False
            if conv.session_id is not None and session_id != conv.session_id:
                return False
            self._sessions.pop(conversion_id, None)
            self._session_expires.pop(conversion_id, None)
            return True

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            for k in [k for k, v in self._sessions.items() if v.session_id == session_id]:
                self._sessions.pop(k, None)
                self._session_expires.pop(k, None)
            for k in [k for k, v in self._scope.items() if v.session_id == session_id]:
                self._scope.pop(k, None)
            for k in [k for k, v in self._units.items() if v.session_id == session_id]:
                self._units.pop(k, None)

    def clear_all(self) -> None:
        with self._lock:
            self._scope.clear()
            self._units.clear()
            self._sessions.clear()
            self._session_expires.clear()

    def session_count(self) -> int:
        with self._lock:
            self._prune_sessions(self._now())
            return len(self._sessions)


__all__ = [
    "CacheStats",
    "ConversionCache",
    "DEFAULT_MAX_SCOPE_ENTRIES",
    "DEFAULT_MAX_SESSIONS",
    "DEFAULT_MAX_UNIT_ENTRIES",
    "DEFAULT_TTL_SECONDS",
]
