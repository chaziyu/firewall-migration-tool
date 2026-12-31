"""Bounded, file-backed storage for streamed HTTP artifacts."""

from __future__ import annotations

import io
from pathlib import Path
import tempfile
import threading
from typing import Any


DEFAULT_ARTIFACT_SPOOL_THRESHOLD_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_EXPORT_ARTIFACT_BYTES = 100 * 1024 * 1024
DEFAULT_MAX_EXPORT_ARTIFACT_STORAGE_BYTES = 300 * 1024 * 1024


class ArtifactStorageLimitError(ValueError):
    """Raised when an artifact would exceed its per-file or aggregate limit."""


class ArtifactStorageBusyError(ArtifactStorageLimitError):
    """Raised when the aggregate temporary storage budget is already reserved."""


class ArtifactSizeLimitError(ArtifactStorageLimitError):
    """Raised when an artifact exceeds its configured maximum size."""


class ArtifactStorageBudget:
    """Reserve a bounded amount of temporary storage until each response closes."""

    def __init__(self, *, max_artifact_bytes: int, max_total_bytes: int) -> None:
        if max_artifact_bytes < 1 or max_total_bytes < max_artifact_bytes:
            raise ValueError("Artifact storage limits must be positive and aggregate storage must fit one artifact")
        self.max_artifact_bytes = max_artifact_bytes
        self.max_total_bytes = max_total_bytes
        self._reserved_bytes = 0
        self._lock = threading.Lock()

    @property
    def reserved_bytes(self) -> int:
        with self._lock:
            return self._reserved_bytes

    def reserve(self, size: int) -> None:
        with self._lock:
            if size < 0 or self._reserved_bytes + size > self.max_total_bytes:
                raise ArtifactStorageBusyError("Export storage is busy; retry after another download completes")
            self._reserved_bytes += size

    def release(self, size: int) -> None:
        with self._lock:
            self._reserved_bytes = max(0, self._reserved_bytes - size)


class BoundedArtifactFile(io.BufferedIOBase):
    """Seekable spooled file with per-artifact and app-wide storage reservations."""

    def __init__(
        self,
        budget: ArtifactStorageBudget,
        *,
        spool_threshold_bytes: int = DEFAULT_ARTIFACT_SPOOL_THRESHOLD_BYTES,
        temp_dir: str | Path | None = None,
    ) -> None:
        if not 1 <= spool_threshold_bytes <= budget.max_artifact_bytes:
            raise ValueError("Artifact spool threshold must fit the configured artifact size limit")
        self._budget = budget
        self._reservation = budget.max_artifact_bytes
        self._spool = None
        self._sealed = False
        self._reserved = False
        budget.reserve(self._reservation)
        self._reserved = True
        try:
            spool_dir: str | None = None
            if temp_dir is not None:
                target_dir = Path(temp_dir)
                target_dir.mkdir(parents=True, exist_ok=True)
                spool_dir = str(target_dir)
            self._spool = tempfile.SpooledTemporaryFile(
                max_size=spool_threshold_bytes,
                mode="w+b",
                dir=spool_dir,
            )
            self._size = 0
        except BaseException:
            budget.release(self._reservation)
            self._reserved = False
            raise

    def seal_for_transfer(self) -> int:
        """Finish generation once, retaining the spool reservation until close."""
        if not self.writable():
            raise ValueError("Artifact is closed or already registered")
        size = self.seek(0, io.SEEK_END)
        self.seek(0)
        self._sealed = True
        return size

    def writable(self) -> bool:
        return not self.closed and not self._sealed

    def readable(self) -> bool:
        return not self.closed

    def seekable(self) -> bool:
        return not self.closed

    def write(self, data: bytes | bytearray | memoryview) -> int:
        if self.closed:
            raise ValueError("I/O operation on closed artifact")
        if self._sealed:
            raise io.UnsupportedOperation("Artifact is sealed for transfer")
        start = self._spool.tell()
        end = start + len(data)
        if end > self._budget.max_artifact_bytes:
            raise ArtifactSizeLimitError("Export exceeds the artifact size limit")
        written = self._spool.write(data)
        self._size = max(self._size, start + written)
        return written

    def read(self, size: int = -1) -> bytes:
        return self._spool.read(size)

    def readinto(self, buffer: Any) -> int:
        return self._spool.readinto(buffer)

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        return self._spool.seek(offset, whence)

    def tell(self) -> int:
        return self._spool.tell()

    def truncate(self, size: int | None = None) -> int:
        if self._sealed:
            raise io.UnsupportedOperation("Artifact is sealed for transfer")
        target = self._spool.tell() if size is None else size
        if target > self._budget.max_artifact_bytes:
            raise ArtifactSizeLimitError("Export exceeds the artifact size limit")
        new_size = self._spool.truncate(size)
        self._size = new_size
        return new_size

    def flush(self) -> None:
        if self._spool is not None:
            self._spool.flush()

    def fileno(self) -> int:
        if self._sealed:
            raise io.UnsupportedOperation("Artifact is sealed for transfer")
        return self._spool.fileno()

    def close(self) -> None:
        if self.closed:
            return
        try:
            super().close()
        finally:
            try:
                if self._spool is not None:
                    self._spool.close()
            finally:
                if self._reserved:
                    self._budget.release(self._reservation)
                    self._reserved = False


def artifact_file_for_app(app: Any) -> BoundedArtifactFile:
    """Create an artifact spool using the current app's configured limits."""
    budget = app.extensions["artifact_storage_budget"]
    return BoundedArtifactFile(
        budget,
        spool_threshold_bytes=int(app.config["EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES"]),
        temp_dir=app.config.get("ARTIFACT_TEMP_DIR"),
    )


__all__ = [
    "ArtifactStorageBudget",
    "ArtifactSizeLimitError",
    "ArtifactStorageBusyError",
    "ArtifactStorageLimitError",
    "BoundedArtifactFile",
    "DEFAULT_ARTIFACT_SPOOL_THRESHOLD_BYTES",
    "DEFAULT_MAX_EXPORT_ARTIFACT_BYTES",
    "DEFAULT_MAX_EXPORT_ARTIFACT_STORAGE_BYTES",
    "artifact_file_for_app",
]
