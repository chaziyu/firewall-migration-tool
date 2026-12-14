"""One-time token stores for desktop open and save file transfers."""

from __future__ import annotations

import os
import secrets
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


def _default_max_desktop_open_bytes() -> int:
    raw = os.environ.get("FWMIGRATE_TSF_MAX_ZIP_MB", "500")
    try:
        mb = int(raw)
    except (TypeError, ValueError):
        mb = 500
    return max(500, mb) * 1024 * 1024


MAX_DESKTOP_SAVE_BYTES = 100 * 1024 * 1024
MAX_DESKTOP_OPEN_BYTES = _default_max_desktop_open_bytes()
MAX_DESKTOP_INLINE_OPEN_BYTES = 8 * 1024 * 1024


class _DesktopOpenFileStore:
    """Thread-safe one-time token store for streaming large selected files over loopback."""

    def __init__(self, *, ttl_seconds: float = 120.0, max_entries: int = 8) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[Path, float]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [tok for tok, (_, expires_at) in self._entries.items() if expires_at <= now]
        for tok in expired:
            del self._entries[tok]

    def register(self, path: Path) -> str:
        """Register a local file path and return a short-lived one-time token."""
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            while len(self._entries) >= self._max_entries:
                oldest_tok = next(iter(self._entries))
                del self._entries[oldest_tok]
            token = secrets.token_urlsafe(24)
            self._entries[token] = (path, now + self._ttl_seconds)
            return token

    def consume(self, token: str) -> Path | None:
        """Consume a one-time token and return its path if valid and unexpired."""
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.pop(token, None)
        if entry is None:
            return None
        path, expires_at = entry
        if expires_at <= now:
            return None
        try:
            if not path.is_file():
                return None
        except OSError:
            return None
        return path


class _DesktopTransferStore:
    """Store bounded, one-time desktop export uploads as private temporary files."""

    def __init__(self, *, ttl_seconds: float = 120.0, max_entries: int = 8) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._temp_dir = tempfile.TemporaryDirectory(prefix="fwmigrate-transfer-")
        self._entries: dict[str, tuple[Path, float]] = {}
        self._pending = 0

    @staticmethod
    def _remove(path: Path) -> None:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass

    def _prune_locked(self, now: float) -> None:
        expired = [token for token, (_, expires_at) in self._entries.items() if expires_at <= now]
        for token in expired:
            path, _ = self._entries.pop(token)
            self._remove(path)

    def register_stream(self, stream: Any, size: int) -> str:
        if not 0 <= size <= MAX_DESKTOP_SAVE_BYTES:
            raise ValueError("Export exceeds desktop save size limit")
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            if len(self._entries) + self._pending >= self._max_entries:
                raise ValueError("Too many pending desktop transfers")
            self._pending += 1
        path = Path(self._temp_dir.name) / (secrets.token_hex(24) + ".bin")
        written = 0
        reserved = True
        try:
            with path.open("xb") as output:
                while written < size:
                    chunk = stream.read(min(1024 * 1024, size - written))
                    if not chunk:
                        raise ValueError("Export upload ended before its declared size")
                    output.write(chunk)
                    written += len(chunk)
                output.flush()
                os.fsync(output.fileno())
            with self._lock:
                self._pending -= 1
                reserved = False
                token = secrets.token_urlsafe(32)
                self._entries[token] = (path, now + self._ttl_seconds)
            return token
        except BaseException:
            if reserved:
                with self._lock:
                    self._pending -= 1
            self._remove(path)
            raise

    def consume(self, token: str) -> Path | None:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.pop(token, None)
        if entry is None:
            return None
        path, expires_at = entry
        if expires_at <= now or not path.is_file():
            self._remove(path)
            return None
        return path

    def discard(self, path: Path) -> None:
        self._remove(path)

    def discard_token(self, token: str) -> bool:
        with self._lock:
            entry = self._entries.pop(token, None)
        if entry is None:
            return False
        self._remove(entry[0])
        return True
