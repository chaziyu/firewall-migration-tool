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
        self._fmc_entries: dict[str, tuple[Path, float, tuple[int, int, int, int]]] = {}
        self._local_entries: dict[tuple[str, str], tuple[Path, float, tuple[int, int, int, int]]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [tok for tok, (_, expires_at) in self._entries.items() if expires_at <= now]
        for tok in expired:
            del self._entries[tok]

    def register_fmc(self, path: Path) -> str:
        from fwmigrate.collection.cisco_ftd.fmc.backup.archive import BackupLimits, file_identity

        path = path.resolve(strict=True)
        identity = file_identity(path)
        if path.suffix.lower() != ".tar" or not path.is_file() or not 0 < identity[2] <= BackupLimits().archive_bytes:
            raise ValueError("Invalid FMC TAR file")
        now = time.monotonic()
        with self._lock:
            self._fmc_entries = {key: value for key, value in self._fmc_entries.items() if value[1] > now}
            while len(self._fmc_entries) >= self._max_entries:
                del self._fmc_entries[next(iter(self._fmc_entries))]
            token = secrets.token_urlsafe(24)
            self._fmc_entries[token] = (path, now + self._ttl_seconds, identity)
        return token

    def consume_fmc(self, token: str):
        from fwmigrate.collection.cisco_ftd.fmc.backup.archive import file_identity

        with self._lock:
            entry = self._fmc_entries.pop(token, None)
        if entry is None:
            return None
        path, expiry, identity = entry
        try:
            if expiry > time.monotonic() and file_identity(path) == identity and path.is_file():
                return path, identity
        except OSError:
            pass
        return None

    def register_local(self, path: Path, *, purpose: str = "checkpoint", max_bytes: int | None = None) -> str:
        from fwmigrate.web_support.file_source import local_file_identity

        path = path.resolve(strict=True)
        identity = local_file_identity(path)
        limit = MAX_DESKTOP_OPEN_BYTES if max_bytes is None else max_bytes
        if not path.is_file() or not 0 < identity[2] <= limit:
            raise ValueError("Invalid local file")
        now = time.monotonic()
        with self._lock:
            self._local_entries = {key: value for key, value in self._local_entries.items() if value[1] > now}
            while len(self._local_entries) >= self._max_entries:
                del self._local_entries[next(iter(self._local_entries))]
            token = secrets.token_urlsafe(24)
            self._local_entries[purpose, token] = (path, now + self._ttl_seconds, identity)
        return token

    def consume_local(self, token: str, *, purpose: str = "checkpoint"):
        from fwmigrate.web_support.file_source import local_file_identity

        with self._lock:
            entry = self._local_entries.pop((purpose, token), None)
        if entry is None:
            return None
        path, expiry, identity = entry
        try:
            if expiry > time.monotonic() and local_file_identity(path) == identity and path.is_file():
                return path, identity
        except OSError:
            pass
        return None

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


class _ArtifactTransfer:
    """Own a generated spool until consumed, cancelled or expired."""

    def __init__(self, stream: Any, size: int) -> None:
        self.stream = stream
        self.size = size
        self.timer: threading.Timer | None = None

    def close(self) -> None:
        if self.timer:
            self.timer.cancel()
        self.stream.close()


class _DesktopTransferStore:
    """Own one-time generated artifacts and private staged uploads."""

    def __init__(self, *, ttl_seconds: float = 120.0, max_entries: int = 8) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._temp_dir = tempfile.TemporaryDirectory(prefix="fwmigrate-transfer-")
        self._entries: dict[str, tuple[Path | _ArtifactTransfer, float]] = {}
        self._pending = 0

    @staticmethod
    def _remove(path: Path | _ArtifactTransfer) -> None:
        if isinstance(path, _ArtifactTransfer):
            path.close()
            return
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass

    def _prune_locked(self, now: float) -> None:
        expired = [token for token, (_, expires_at) in self._entries.items() if expires_at <= now]
        for token in expired:
            path, _ = self._entries.pop(token)
            self._remove(path)

    def register_artifact(self, stream: Any) -> tuple[str, int]:
        from fwmigrate.infrastructure.artifact_storage import BoundedArtifactFile

        if not isinstance(stream, BoundedArtifactFile):
            raise TypeError("Expected a generated export artifact")
        with self._lock:
            now = time.monotonic()
            self._prune_locked(now)
            if len(self._entries) + self._pending >= self._max_entries:
                raise ValueError("Too many pending desktop transfers")
            size = stream.seal_for_transfer()
            if not 0 < size <= MAX_DESKTOP_SAVE_BYTES:
                raise ValueError("Invalid desktop artifact size")
            token = secrets.token_urlsafe(32)
            artifact = _ArtifactTransfer(stream, size)
            # Release the storage reservation even when the desktop goes idle.
            timer = threading.Timer(self._ttl_seconds, self.discard_token, args=(token,))
            timer.daemon = True
            artifact.timer = timer
            timer.start()
            self._entries[token] = (artifact, now + self._ttl_seconds)
            return token, size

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

    async def register_async_stream(self, receive: Any, size: int) -> str:
        """Stream an ASGI HTTP body directly to disk without buffering it in memory."""
        import asyncio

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
                while True:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        break
                    chunk = message.get("body") or b""
                    if chunk:
                        written += len(chunk)
                        if written > size:
                            raise ValueError("Export exceeds desktop save size limit")
                        await asyncio.to_thread(output.write, chunk)
                    if not message.get("more_body", False):
                        break
                if written != size:
                    raise ValueError("Export upload ended before its declared size")
                await asyncio.to_thread(output.flush)
                await asyncio.to_thread(os.fsync, output.fileno())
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
        """Consume a staged file, rejecting and closing stream-only transfers."""
        entry = self.consume_transfer(token)
        if isinstance(entry, _ArtifactTransfer):
            entry.close()
            return None
        return entry

    def consume_transfer(self, token: str) -> Path | _ArtifactTransfer | None:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.pop(token, None)
        if entry is None:
            return None
        path, expires_at = entry
        if isinstance(path, _ArtifactTransfer):
            if path.timer:
                path.timer.cancel()
            return path
        if expires_at <= now or not path.is_file():
            self._remove(path)
            return None
        return path

    def discard(self, path: Path | _ArtifactTransfer) -> None:
        self._remove(path)

    def discard_token(self, token: str) -> bool:
        with self._lock:
            entry = self._entries.pop(token, None)
        if entry is None:
            return False
        self._remove(entry[0])
        return True
