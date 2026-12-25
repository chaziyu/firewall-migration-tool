"""Ephemeral, read-only ZIP storage for indexed TSF sessions."""
from __future__ import annotations

from collections import OrderedDict
import os
import struct
from pathlib import Path
import zipfile
import zlib

CACHE_BYTES = 32 * 1024**2
_FIXED_MTIME_NS = 1_700_000_000_000_000_000


def entry_path(entry):
    """Resolve a file for either storage strategy; no runtime checks in readers."""
    storage = getattr(entry, 'storage', None)
    return storage.materialize(entry.rel_path) if storage is not None else entry.abs_path


def zip_directory_within_limits(source, max_members, max_metadata_bytes):
    """Bound central directory allocation using CPython's ZIP64-aware end parser."""
    from io import BytesIO

    with (source.open('rb') if isinstance(source, Path) else BytesIO(source)) as stream:
        end = zipfile._EndRecData(stream)
        if end is None:
            return False
        size = end[zipfile._ECD_SIZE]
        count = end[zipfile._ECD_ENTRIES_TOTAL]
        if not (0 <= size <= max_metadata_bytes and 0 <= count <= max_members):
            return False
        # Check actual record count before ZipFile allocates its ZipInfo list;
        # the end record's count is not trustworthy on its own.
        start = end[zipfile._ECD_LOCATION] - size
        if end[zipfile._ECD_SIGNATURE] == zipfile.stringEndArchive64:
            start -= zipfile.sizeEndCentDir64 + zipfile.sizeEndCentDir64Locator
        if start < 0:
            return False
        stream.seek(start)
        directory = stream.read(size)
        if len(directory) != size:
            return False
        offset = seen = 0
        while offset < size:
            if size - offset < 46 or not directory.startswith(b'PK\x01\x02', offset):
                return False
            extra = sum(struct.unpack_from('<HHH', directory, offset + 28))
            offset += 46 + extra
            seen += 1
            if offset > size or seen > max_members:
                return False
        return seen == count


class ZipArchiveStorage:
    def __init__(self, source, root, archive, members, max_bytes, max_single_bytes):
        self.source = Path(source)
        self.root = Path(root)
        self.archive = archive
        self.members = members
        self.max_bytes = max_bytes
        self.max_single_bytes = max_single_bytes
        self.cache = OrderedDict()
        self.failed = set()
        self.cached_bytes = 0
        self.closed = False
        self._identity = self._file_identity()

    def _file_identity(self):
        info = self.source.stat()
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns

    def materialize(self, name):
        from .extractor import _stream_member

        if self.closed or name in self.failed or name not in self.members:
            raise OSError('Indexed TSF file is unavailable.')
        if self._file_identity() != self._identity or not self.root.is_dir():
            raise OSError('TSF archive changed or expired.')
        path = self.root / name
        if name in self.cache and path.is_file():
            self.cache.move_to_end(name)
            return path
        if name in self.cache:
            self.cached_bytes -= self.cache.pop(name)
        info = self.members[name]
        try:
            with self.archive.open(info, 'r') as stream:
                size, reason = _stream_member(
                    stream, path, self.cached_bytes, self.max_bytes, self.max_single_bytes)
            if reason or size != info.file_size:
                raise OSError('Indexed TSF member failed validation.')
            os.utime(path, ns=(_FIXED_MTIME_NS, _FIXED_MTIME_NS))
        except (OSError, EOFError, RuntimeError, ValueError, zipfile.BadZipFile, zlib.error) as exc:
            path.unlink(missing_ok=True)
            self.failed.add(name)
            raise OSError('Indexed TSF member could not be read safely.') from exc
        self.cache[name] = size
        self.cached_bytes += size
        return path

    def trim(self, limit=CACHE_BYTES):
        """Run only when no consumer holds a file from this request."""
        while self.cached_bytes > limit and self.cache:
            name, size = next(iter(self.cache.items()))
            try:
                (self.root / name).unlink(missing_ok=True)
            except OSError:
                break
            self.cache.pop(name)
            self.cached_bytes -= size

    def close(self):
        if not self.closed:
            self.closed = True
            self.archive.close()
            self.trim(0)
