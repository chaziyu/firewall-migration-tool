"""Shared bounded local file-source resolution for desktop token intake."""

from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
from typing import BinaryIO, Callable, Iterator

from fwmigrate.application.errors import SourceLimitError
from fwmigrate.collection.contracts import CollectionError


def read_bounded(stream: BinaryIO, *, max_bytes: int, chunk_size: int = 1024**2) -> bytes:
    """Read at most max_bytes from stream without allocating max_bytes for small seekable files."""
    if max_bytes < 0:
        raise ValueError("max_bytes must not be negative")
    if stream.seekable():
        position = stream.tell()
        stream.seek(0, 2)
        remaining = stream.tell() - position
        stream.seek(position)
        if not 0 <= remaining <= max_bytes:
            raise SourceLimitError("Source configuration exceeds the size limit.")
        raw = stream.read(remaining + 1)
        if len(raw) > max_bytes:
            raise SourceLimitError("Source configuration exceeds the size limit.")
        return raw
    raw = bytearray()
    while chunk := stream.read(min(chunk_size, max_bytes + 1 - len(raw))):
        raw.extend(chunk)
        if len(raw) > max_bytes:
            raise SourceLimitError("Source configuration exceeds the size limit.")
    return bytes(raw)


def local_file_identity(path: Path) -> tuple[int, int, int, int]:
    """Return (st_dev, st_ino, st_size, st_mtime_ns) for tamper/replacement checks."""
    stat = os.stat(path, follow_symlinks=False)
    return (int(stat.st_dev), int(stat.st_ino), int(stat.st_size), int(stat.st_mtime_ns))


def _matches_suffix(name: str, allowed_suffixes: tuple[str, ...] | None) -> bool:
    if not allowed_suffixes:
        return True
    lowered = name.lower()
    return any(lowered.endswith(suffix) for suffix in allowed_suffixes)


@contextmanager
def open_local_file_token(
    token: object,
    consume: Callable[[str], tuple[Path, tuple[int, int, int, int]] | None] | None,
    *,
    max_bytes: int,
    allowed_suffixes: tuple[str, ...] | None = None,
) -> Iterator[tuple[Path, BinaryIO]]:
    """Consume a one-time desktop file token, verify identity and limits, and yield an open stream."""
    if not callable(consume):
        raise PermissionError("Native local file selection is unavailable.")
    if not isinstance(token, str) or len(token) != 32:
        raise CollectionError("Invalid native file token.")
    selected = consume(token)
    if selected is None:
        raise CollectionError("Native file selection expired or changed.")
    path, expected_identity = selected
    if not _matches_suffix(path.name, allowed_suffixes):
        raise CollectionError("Selected file type is not supported by this endpoint.")
    try:
        current_identity = local_file_identity(path)
    except OSError as exc:
        raise CollectionError("Selected file could not be accessed.") from exc
    if current_identity != expected_identity:
        raise CollectionError("Selected file changed before it could be read.")
    size = current_identity[2]
    if not 0 < size <= max_bytes:
        raise CollectionError("Selected file exceeds the upload limit or is empty.")
    with open(path, "rb") as stream:
        yield path, stream
