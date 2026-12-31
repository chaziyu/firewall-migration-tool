"""Session-scoped source digest authorization store."""

from __future__ import annotations

from collections import OrderedDict
import threading
import time
from typing import Callable

from fwmigrate.storage.lifecycle import is_expired, refresh_expiry

from .settings import DEFAULT_CACHE_TTL_SECONDS, DEFAULT_SOURCE_SESSION_MAX_ENTRIES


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
        self._rejections = 0

    def _prune_locked(self, now: float) -> None:
        expired = [key for key, expires_at in self._entries.items() if is_expired(expires_at, now)]
        for key in expired:
            self._entries.pop(key, None)
        while len(self._entries) > self._max_entries:
            self._entries.popitem(last=False)

    def touch_session(self, session_id: str | None) -> list[tuple[str, str]]:
        """Refresh expiry for live entries owned by session_id; never revives expired ones."""
        if not session_id:
            return []
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            deadline = refresh_expiry(now, self._ttl_seconds)
            refreshed: list[tuple[str, str]] = []
            for key in [k for k in self._entries if k[0] == session_id]:
                self._entries[key] = deadline
                self._entries.move_to_end(key)
                refreshed.append((key[1], key[2]))
            return refreshed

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
            with self._lock:
                self._rejections += 1
            return False
        key = (session_id, vendor_id, source_digest)
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            if key not in self._entries:
                self._rejections += 1
                return False
            self._entries[key] = now + self._ttl_seconds
            self._entries.move_to_end(key)
            return True

    def is_authorized(self, session_id: str | None, vendor_id: str, source_digest: str) -> bool:
        """Check whether session_id currently owns (vendor_id, source_digest) without mutating stats."""
        if not session_id:
            return False
        key = (session_id, vendor_id, source_digest)
        with self._lock:
            self._prune_locked(self._clock())
            return key in self._entries

    def is_owned_by_any(self, vendor_id: str, source_digest: str) -> bool:
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            return any(v == vendor_id and d == source_digest for (_, v, d) in self._entries)

    def revoke(self, session_id: str | None, vendor_id: str, source_digest: str) -> bool:
        """Revoke one session entry and return True if (vendor_id, source_digest) is now orphaned."""
        if not session_id:
            return False
        key = (session_id, vendor_id, source_digest)
        with self._lock:
            self._prune_locked(self._clock())
            removed = self._entries.pop(key, None) is not None
            if not removed:
                return False
            return not any(v == vendor_id and d == source_digest for (_, v, d) in self._entries)

    def clear_session(self, session_id: str) -> list[tuple[str, str]]:
        """Revoke all authorizations for session_id and return any orphaned (vendor_id, digest) pairs."""
        with self._lock:
            now = self._clock()
            self._prune_locked(now)
            removed_pairs: list[tuple[str, str]] = []
            for key in [key for key in self._entries if key[0] == session_id]:
                self._entries.pop(key, None)
                removed_pairs.append((key[1], key[2]))
            still_owned = {(v, d) for (_, v, d) in self._entries}
            return [pair for pair in removed_pairs if pair not in still_owned]

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._rejections = 0

    def stats(self) -> dict[str, int]:
        with self._lock:
            self._prune_locked(self._clock())
            return {
                "entries": len(self._entries),
                "max_entries": self._max_entries,
                "rejections": self._rejections,
            }

    def __len__(self) -> int:
        with self._lock:
            self._prune_locked(self._clock())
            return len(self._entries)
