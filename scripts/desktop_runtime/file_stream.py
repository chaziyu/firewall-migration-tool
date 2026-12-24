"""Owned temporary file stream wrapper for one-time desktop transfers."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .file_store import _ArtifactTransfer, _DesktopTransferStore


class _OwnedFileStream:
    """Close and remove a one-time temporary file even if the response is never read."""

    def __init__(self, stream: Any, path: Path | _ArtifactTransfer, store: _DesktopTransferStore, on_close: Any = None) -> None:
        self._stream = stream
        self._path = path
        self._store = store
        self._on_close = on_close
        self._closed = False

    def __iter__(self):
        try:
            while True:
                chunk = self._stream.read(1024 * 1024)
                if not chunk:
                    break
                yield chunk
        finally:
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if isinstance(self._path, Path):
                self._stream.close()
        finally:
            try:
                self._store.discard(self._path)
            finally:
                if self._on_close is not None:
                    self._on_close()
