"""Short-lived tokens for native-selected input files and generated artifacts."""

from __future__ import annotations

from pathlib import Path
from copy import deepcopy
import secrets
import shutil
import tempfile
import threading
import time
from typing import BinaryIO, Callable


class FileTokenStore:
    def __init__(self, *, max_bytes: int, ttl_seconds: float = 120, max_entries: int = 8,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._max_bytes = max_bytes
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[Path, float]] = {}

    def register(self, path: str | Path) -> str:
        target = Path(path).resolve(strict=True)
        if not target.is_file() or target.stat().st_size > self._max_bytes:
            raise ValueError("Selected file is missing or exceeds the desktop upload limit.")
        now = self._clock()
        with self._lock:
            self._prune(now)
            while len(self._entries) >= self._max_entries:
                del self._entries[next(iter(self._entries))]
            token = secrets.token_urlsafe(32)
            self._entries[token] = (target, now + self._ttl_seconds)
        return token

    def consume_text(self, token: str) -> tuple[str, str]:
        with self._lock:
            entry = self._entries.pop(token, None)
        if entry is None:
            raise ValueError("File token is invalid or expired.")
        path, expires_at = entry
        if expires_at <= self._clock():
            raise ValueError("File token is invalid or expired.")
        try:
            with path.open("rb") as source:
                raw = source.read(self._max_bytes + 1)
        except OSError as exc:
            raise ValueError("Selected file is no longer available.") from exc
        if len(raw) > self._max_bytes:
            raise ValueError("Selected file exceeds the desktop upload limit.")
        try:
            return raw.decode("utf-8"), path.name
        except UnicodeDecodeError as exc:
            raise ValueError("Configuration file is not valid UTF-8.") from exc

    def consume_path(self, token: str) -> tuple[Path, str]:
        """Consume a selected-file token without copying a large binary archive."""
        with self._lock:
            entry = self._entries.pop(token, None)
        if entry is None:
            raise ValueError("File token is invalid or expired.")
        path, expires_at = entry
        if expires_at <= self._clock():
            raise ValueError("File token is invalid or expired.")
        try:
            if not path.is_file() or path.stat().st_size > self._max_bytes:
                raise ValueError("Selected file is missing or exceeds the desktop upload limit.")
        except OSError as exc:
            raise ValueError("Selected file is no longer available.") from exc
        return path, path.name

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def _prune(self, now: float) -> None:
        for token in [token for token, (_, expiry) in self._entries.items() if expiry <= now]:
            del self._entries[token]


class ArtifactStore:
    def __init__(self, *, ttl_seconds: float = 1800, max_entries: int = 8,
                 clock: Callable[[], float] = time.monotonic) -> None:
        self._root = Path(tempfile.mkdtemp(prefix="fwmigrate-artifacts-"))
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[Path, str, float]] = {}

    def create(self, content: bytes, filename: str) -> dict[str, object]:
        return self.create_with(filename, lambda output: output.write(content))

    def create_with(self, filename: str, write: Callable[[BinaryIO], None]) -> dict[str, object]:
        safe_name = Path(filename or "export.xlsx").name or "export.xlsx"
        token = secrets.token_urlsafe(32)
        path = self._root / token
        try:
            with path.open("wb") as output:
                write(output)
            size = path.stat().st_size
        except BaseException:
            path.unlink(missing_ok=True)
            raise
        now = self._clock()
        with self._lock:
            self._prune(now)
            while len(self._entries) >= self._max_entries:
                self._remove(next(iter(self._entries)))
            self._entries[token] = (path, safe_name, now + self._ttl_seconds)
        return {"artifact_token": token, "filename": safe_name, "size": size}

    def save(self, token: str, destination: str | Path) -> dict[str, object]:
        target = Path(destination)
        if not target.is_absolute() or not target.parent.is_dir():
            raise ValueError("Save destination is invalid.")
        with self._lock:
            self._prune(self._clock())
            entry = self._entries.get(token)
            if entry is None:
                raise ValueError("Artifact token is invalid or expired.")
            source, filename, _ = entry
            staged = target.with_name(f".{target.name}.{secrets.token_hex(8)}.tmp")
            try:
                shutil.copyfile(source, staged)
                staged.replace(target)
            except OSError:
                staged.unlink(missing_ok=True)
                raise
            self._remove(token)
        return {"saved": True, "filename": target.name, "path": str(target), "artifact_name": filename}

    def close(self) -> None:
        with self._lock:
            self._entries.clear()
        shutil.rmtree(self._root, ignore_errors=True)

    def clear(self) -> None:
        with self._lock:
            for token in list(self._entries):
                self._remove(token)

    def _remove(self, token: str) -> None:
        entry = self._entries.pop(token, None)
        if entry is not None:
            entry[0].unlink(missing_ok=True)

    def _prune(self, now: float) -> None:
        for token in [token for token, (_, _, expiry) in self._entries.items() if expiry <= now]:
            self._remove(token)


class MigrationArtifactStore:
    """Bounded short-lived store for structured migration artifacts kept off IPC."""

    def __init__(self, *, ttl_seconds: float = 1800, max_entries: int = 8,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if ttl_seconds <= 0 or max_entries < 1:
            raise ValueError("Migration artifact limits must be positive")
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[str, str, object, float]] = {}

    def put(self, pair_id: str, source_digest: str, artifact: object) -> str:
        if not isinstance(pair_id, str) or not pair_id or not isinstance(source_digest, str):
            raise ValueError("Migration artifact binding is invalid")
        now = self._clock()
        token = secrets.token_urlsafe(32)
        entry = (pair_id, source_digest, deepcopy(artifact), now + self._ttl_seconds)
        with self._lock:
            self._prune(now)
            while len(self._entries) >= self._max_entries:
                del self._entries[next(iter(self._entries))]
            self._entries[token] = entry
        return token

    def get(self, token: str, pair_id: str, source_digest: str) -> object:
        now = self._clock()
        with self._lock:
            self._prune(now)
            entry = self._entries.get(token) if isinstance(token, str) else None
            if entry is None:
                raise ValueError("Migration artifact token is invalid or expired")
            stored_pair, stored_digest, artifact, _expires_at = entry
            if stored_pair != pair_id or stored_digest != source_digest:
                raise ValueError("Migration artifact token is bound to another migration or source")
            return deepcopy(artifact)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def _prune(self, now: float) -> None:
        expired = [token for token, (_, _, _, expiry) in self._entries.items() if expiry <= now]
        for token in expired:
            del self._entries[token]
