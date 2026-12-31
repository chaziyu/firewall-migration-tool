"""Validates and safely extracts TSF ZIP archives to isolated session directories.

Security hardening:
  - Session ID validation: strict 32-character lowercase hex UUID check.
  - Path traversal: every member path is resolved and confirmed to stay
    inside the session root before extraction.
  - Symlinks inside ZIPs: symlink entries and any member resolving outside
    the session root are skipped.
  - Depth limit: paths deeper than MAX_DEPTH directories are skipped.
  - Executable signatures & extensions: members matching known PE/ELF/script
    signatures or blocked extensions are skipped.
  - Max total extracted size: aborts member extraction beyond MAX_EXTRACT_BYTES.
  - Password-protected ZIPs: detected and rejected with a clear message.
"""

from __future__ import annotations

import gzip
import io
import logging
import os
import re
import stat
import tarfile
import tempfile
import uuid
import zipfile
import zlib
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable

from fwmigrate.storage.cleanup import recover_orphaned_entries, safe_delete_path
from .archive_storage import ZipArchiveStorage, zip_directory_within_limits

_LOGGER = logging.getLogger(__name__)
_UPLOAD_STAGING_PREFIX = "_upload_"

DEFAULT_SESSIONS_ROOT = Path(
    os.environ.get("TSF_SESSIONS_DIR") or Path(tempfile.gettempdir()) / "fwmigrate_tsf_sessions"
)

from fwmigrate.collection.source_limits import (
    DEFAULT_TSF_EXTRACT_BYTES,
    DEFAULT_TSF_FILE_BYTES,
    DEFAULT_TSF_MIB,
    MIB,
)

MAX_DEPTH = 20
MAX_EXTRACT_BYTES = DEFAULT_TSF_EXTRACT_BYTES  # 5 GiB total extracted size guard
MAX_ZIP_MB = DEFAULT_TSF_MIB  # default maximum accepted ZIP upload in MiB
EXTRACT_CHUNK_BYTES = 256 * 1024
MAX_SINGLE_FILE_MB = DEFAULT_TSF_FILE_BYTES // MIB  # skip individual members larger than this

_SESSION_ID_RE = re.compile(r"^[0-9a-f]{32}$")

_SKIP_SIGS: tuple[bytes, ...] = (
    b"mz",  # PE Windows exe/dll (lowercased compare)
    b"\x7felf",  # ELF Linux binary (lowercased compare)
    b"#!/",  # shell shebang
    b"<?php",  # PHP
)

_SKIP_EXTS: frozenset[str] = frozenset({
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".jar",
    ".class",
    ".pyc",
})


@dataclass
class ExtractionResult:
    """Outcome of TSF ZIP validation and extraction."""

    success: bool
    session_id: str = ""
    session_path: Path | None = None
    total_files: int = 0
    total_bytes: int = 0
    skipped: list[str] = field(default_factory=list)
    error: str = ""
    archive_storage: ZipArchiveStorage | None = field(default=None, repr=False)


def is_valid_session_id(session_id: str) -> bool:
    """Return True if session_id is a strict 32-char lowercase hex UUID."""
    return isinstance(session_id, str) and bool(_SESSION_ID_RE.fullmatch(session_id))


def _resolve_sessions_root(sessions_root: Path | None) -> Path:
    return sessions_root if sessions_root is not None else DEFAULT_SESSIONS_ROOT


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    return stat.S_ISLNK(mode) if mode else False


_TAR_SUFFIXES: tuple[str, ...] = (".tgz", ".tar.gz", ".tar")
_GZIP_MAGIC = b"\x1f\x8b"


def _is_tar_source(source: bytes | Path | BinaryIO) -> bool:
    if not isinstance(source, (bytes, Path)):
        signature = source.read(2)
        source.seek(0)
        return str(source.name).lower().endswith(_TAR_SUFFIXES) or signature == _GZIP_MAGIC
    if isinstance(source, Path):
        if source.name.lower().endswith(_TAR_SUFFIXES):
            return True
        try:
            with source.open("rb") as fh:
                return fh.read(2) == _GZIP_MAGIC
        except OSError:
            return False
    return source[:2] == _GZIP_MAGIC


def _clean_tar_member_name(name: str) -> str | None:
    if not name or name.startswith(("/", "\\")):
        return None
    cleaned = name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned or Path(cleaned).is_absolute():
        return None
    return cleaned


def _remove_session_dir(session_path: Path, root_base: Path) -> bool:
    """Safely delete a session directory inside root_base without following links."""
    return safe_delete_path(session_path, allowed_root=root_base)


def _has_blocked_signature(header: bytes) -> bool:
    """Apply the same executable screening to discovery and extraction."""
    return header.lower().startswith(_SKIP_SIGS)


def _stream_member(stream, dest: Path, extracted_bytes: int, max_extract_bytes: int = MAX_EXTRACT_BYTES,
                   max_single_bytes: int | None = None) -> tuple[int, str]:
    """Screen signatures and publish only fully extracted, bounded regular files."""
    first = stream.read(16)
    if _has_blocked_signature(first):
        return 0, "exec-sig"
    single_limit = MAX_SINGLE_FILE_MB * 1024**2 if max_single_bytes is None else max_single_bytes
    written = 0
    temporary = None
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=dest.parent, prefix=".extract-", delete=False) as out:
            temporary = Path(out.name)
            chunk = first
            while chunk:
                if written + len(chunk) > single_limit:
                    return 0, "file-too-large"
                if extracted_bytes + written + len(chunk) > max_extract_bytes:
                    return 0, "total-size-exceeded"
                out.write(chunk)
                written += len(chunk)
                chunk = stream.read(EXTRACT_CHUNK_BYTES)
        temporary.replace(dest)
        return written, ""
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


class _LimitedTarReader:
    def __init__(self, source, limit):
        self.source, self.remaining = source, limit

    def read(self, size=-1):
        chunk = self.source.read(min(size if size >= 0 else 262144, self.remaining + 1))
        self.remaining -= len(chunk)
        if self.remaining < 0:
            raise _ArchiveLimitError("TSF expanded archive limit exceeded.")
        return chunk


class _ArchiveLimitError(tarfile.ReadError):
    pass


def _extract_tar_archive(
    source: bytes | Path | BinaryIO,
    byte_len: int,
    _p: Callable[[float, str], None],
    *,
    sessions_root: Path | None,
    member_filter=None,
    max_extract_bytes=MAX_EXTRACT_BYTES,
    max_scan_bytes=None,
    max_members=None,
    max_single_bytes=None,
    strict_total_limit=False,
) -> ExtractionResult:
    if max_single_bytes is None:
        max_single_bytes = MAX_SINGLE_FILE_MB * 1024**2
    _p(0.05, "Validating TAR/TGZ archive…")
    root_base = _resolve_sessions_root(sessions_root)
    session_id = uuid.uuid4().hex
    root_base.mkdir(parents=True, exist_ok=True)
    session_path = root_base / session_id
    session_path.mkdir(parents=True, exist_ok=True)
    session_root = session_path.resolve()

    skipped: list[str] = []
    member_count = 0
    extracted_count = 0
    extracted_bytes = 0
    if isinstance(source, Path):
        raw_ctx = source.open("rb")
    else:
        raw_ctx = io.BytesIO(source) if isinstance(source, bytes) else nullcontext(source)

    try:
        with raw_ctx as raw_fh, ExitStack() as stack:
            bounded = (_LimitedTarReader(stack.enter_context(gzip.GzipFile(fileobj=raw_fh)), max_scan_bytes)
                       if max_scan_bytes else None)
            with tarfile.open(fileobj=bounded or raw_fh, mode="r|" if bounded else "r|*",
                              bufsize=EXTRACT_CHUNK_BYTES, stream=True) as tar:
                for member in tar:
                    member_count += 1
                    if max_members and member_count > max_members:
                        raise _ArchiveLimitError("TSF entry limit exceeded.")
                    raw_name = member.name
                    if member.isdir():
                        continue
                    if member.issym() or member.islnk():
                        skipped.append(f"[symlink] {raw_name}")
                        continue
                    if not member.isfile():
                        skipped.append(f"[special] {raw_name}")
                        continue

                    clean_name = _clean_tar_member_name(raw_name)
                    if clean_name is None:
                        skipped.append(f"[traversal] {raw_name}")
                        continue

                    try:
                        dest = (session_root / clean_name).resolve()
                        dest.relative_to(session_root)
                    except ValueError:
                        skipped.append(f"[traversal] {raw_name}")
                        continue

                    if len(Path(clean_name).parts) - 1 > MAX_DEPTH:
                        skipped.append(f"[depth-exceeded] {raw_name}")
                        continue

                    if Path(clean_name).suffix.lower() in _SKIP_EXTS:
                        skipped.append(f"[blocked-ext] {raw_name}")
                        continue

                    if member_filter and not member_filter(clean_name):
                        continue

                    if member.size > max_single_bytes:
                        skipped.append(f"[file-too-large] {raw_name}")
                        continue

                    if extracted_bytes + member.size > max_extract_bytes:
                        if member_filter or strict_total_limit:
                            raise _ArchiveLimitError("TSF selected files exceed the extraction limit.")
                        skipped.append(f"[total-size-exceeded] {raw_name}")
                        continue

                    try:
                        pos = raw_fh.tell()
                    except OSError:
                        pos = 0
                    _p(
                        0.10 + 0.85 * min(1.0, pos / max(1, byte_len)),
                        f"Extracting: {Path(clean_name).name}",
                    )

                    member_stream = tar.extractfile(member)
                    if member_stream is None:
                        continue

                    with member_stream:
                        size, reason = _stream_member(member_stream, dest, extracted_bytes, max_extract_bytes, max_single_bytes)
                    if reason:
                        if strict_total_limit and reason == 'total-size-exceeded':
                            raise _ArchiveLimitError('TSF extracted data exceeds the extraction budget.')
                        skipped.append(f"[{reason}] {raw_name}")
                        continue
                    extracted_count += 1
                    extracted_bytes += size
            if bounded:
                while bounded.read(EXTRACT_CHUNK_BYTES):
                    pass
    except _ArchiveLimitError as exc:
        _remove_session_dir(session_path, root_base)
        return ExtractionResult(success=False, error=str(exc))
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, OSError):
        _remove_session_dir(session_path, root_base)
        return ExtractionResult(
            success=False,
            error="The file is not a valid TAR/TGZ archive.",
        )

    if member_count == 0:
        _remove_session_dir(session_path, root_base)
        return ExtractionResult(success=False, error="The TAR/TGZ archive is empty.")

    if extracted_count == 0:
        _remove_session_dir(session_path, root_base)
        return ExtractionResult(
            success=False,
            error="No extractable files found after security screening.",
            skipped=skipped,
        )

    _p(1.0, f"Done — {extracted_count:,} files extracted.")
    return ExtractionResult(
        success=True,
        session_id=session_id,
        session_path=session_path,
        total_files=extracted_count,
        total_bytes=extracted_bytes,
        skipped=skipped,
    )


def extract_desktop_archive(
    selected: tuple[Path, tuple[int, int, int, int]], *, sessions_root: Path, **options,
) -> ExtractionResult:
    """Read one registered file handle. Only extracted session files belong to the application."""
    path, expected = selected

    def matches(info: os.stat_result) -> bool:
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns) == expected

    changed = ExtractionResult(success=False, error="TSF archive changed. Select it again.")
    with ExitStack() as source_stack:
        stream = source_stack.enter_context(path.open("rb"))
        if not matches(os.fstat(stream.fileno())):
            return changed
        result = validate_and_extract(
            stream, sessions_root=sessions_root, catalog_only=path.suffix.lower() == ".zip", **options,
        )
        if not result.success:
            return result
        try:
            if matches(os.fstat(stream.fileno())) and matches(path.stat(follow_symlinks=False)):
                if result.archive_storage is not None:
                    # ZipFile does not close a caller-supplied stream. Transfer it to the session.
                    source_stack.pop_all()
                return result
        except OSError:
            pass
        if result.archive_storage is not None:
            result.archive_storage.close()
        cleanup_session(result.session_id, sessions_root=sessions_root)
        return changed


def validate_and_extract(
    zip_source: bytes | Path | BinaryIO,
    progress_cb: Callable[[float, str], None] | None = None,
    *,
    max_zip_mb: int = MAX_ZIP_MB,
    sessions_root: Path | None = None,
    member_filter=None,
    max_extract_bytes=MAX_EXTRACT_BYTES,
    max_scan_bytes=None,
    max_members=None,
    max_single_bytes=None,
    strict_total_limit=False,
    catalog_only=False,
    max_metadata_bytes=None,
) -> ExtractionResult:
    """Validate zip_source as a safe TSF archive and extract it to a session directory."""

    def _p(frac: float, msg: str) -> None:
        if progress_cb:
            progress_cb(frac, msg)

    if max_single_bytes is None:
        max_single_bytes = MAX_SINGLE_FILE_MB * 1024**2
    _p(0.0, "Checking file size…")
    if isinstance(zip_source, Path):
        try:
            byte_len = zip_source.stat().st_size
        except OSError as exc:
            return ExtractionResult(success=False, error=f"Cannot read uploaded archive: {exc}")
        open_target: BinaryIO | Path = zip_source
    elif isinstance(zip_source, bytes):
        byte_len = len(zip_source)
        open_target = io.BytesIO(zip_source)
    else:
        byte_len = os.fstat(zip_source.fileno()).st_size
        open_target = zip_source

    size_mb = byte_len / (1024**2)
    if size_mb > max_zip_mb:
        return ExtractionResult(
            success=False,
            error=f"Archive is {size_mb:.1f} MB — exceeds the {max_zip_mb} MB limit.",
        )

    if _is_tar_source(zip_source):
        return _extract_tar_archive(zip_source, byte_len, _p, sessions_root=sessions_root,
                                    member_filter=member_filter, max_extract_bytes=max_extract_bytes,
                                    max_scan_bytes=max_scan_bytes, max_members=max_members, max_single_bytes=max_single_bytes,
                                    strict_total_limit=strict_total_limit)

    _p(0.05, "Validating archive structure…")
    try:
        if max_metadata_bytes is not None and not zip_directory_within_limits(zip_source, max_members, max_metadata_bytes):
            return ExtractionResult(success=False, error="TSF ZIP directory exceeds the metadata limit or is malformed.")
        zf_ctx = zipfile.ZipFile(open_target, "r")
    except zipfile.BadZipFile:
        return ExtractionResult(
            success=False, error="The file is not a valid ZIP archive."
        )
    except Exception as exc:
        return ExtractionResult(success=False, error=f"Cannot open archive: {exc}")

    with ExitStack() as zip_stack:
        zf = zip_stack.enter_context(zf_ctx)
        members = zf.infolist()
        if max_members and len(members) > max_members:
            return ExtractionResult(success=False, error="TSF entry limit exceeded.")
        if not members:
            return ExtractionResult(success=False, error="The ZIP archive is empty.")

        # Probe first non-directory member (or first member) for encryption
        probe_member = next((m for m in members if not m.is_dir()), members[0])
        if probe_member.flag_bits & 0x1:
            return ExtractionResult(
                success=False, error="Password-protected ZIP files are not supported."
            )
        try:
            if not probe_member.is_dir():
                with zf.open(probe_member, "r") as probe_stream:
                    probe_stream.read(1)
        except RuntimeError as exc:
            if "encrypt" in str(exc).lower() or "password" in str(exc).lower():
                return ExtractionResult(
                    success=False, error="Password-protected ZIP files are not supported."
                )
        except Exception:
            pass

        root_base = _resolve_sessions_root(sessions_root)
        _p(0.10, f"Scanning {len(members):,} archive members…")
        session_id = uuid.uuid4().hex
        root_base.mkdir(parents=True, exist_ok=True)
        session_path = root_base / session_id
        session_path.mkdir(parents=True, exist_ok=True)
        session_root = session_path.resolve()

        safe_members: list[zipfile.ZipInfo] = []
        skipped: list[str] = []
        projected_size = 0

        for info in members:
            name = info.filename

            if name.endswith("/") or info.is_dir():
                continue

            if _is_zip_symlink(info):
                skipped.append(f"[symlink] {name}")
                continue

            # Path traversal guard
            try:
                dest = (session_root / name).resolve()
                dest.relative_to(session_root)
            except ValueError:
                skipped.append(f"[traversal] {name}")
                continue

            if len(Path(name).parts) - 1 > MAX_DEPTH:
                skipped.append(f"[depth-exceeded] {name}")
                continue

            if Path(name).suffix.lower() in _SKIP_EXTS:
                skipped.append(f"[blocked-ext] {name}")
                continue

            if member_filter and not member_filter(name):
                continue

            if info.file_size > max_single_bytes:
                skipped.append(f"[file-too-large] {name}")
                continue

            if projected_size + info.file_size > max_extract_bytes:
                if member_filter or strict_total_limit:
                    _remove_session_dir(session_path, root_base)
                    return ExtractionResult(success=False, error="TSF selected files exceed the extraction limit.")
                skipped.append(f"[total-size-exceeded] {name}")
                continue

            projected_size += info.file_size
            safe_members.append(info)

        if not safe_members:
            _remove_session_dir(session_path, root_base)
            return ExtractionResult(
                success=False,
                error="No extractable files found after security screening.",
                skipped=skipped,
            )

        if catalog_only and not isinstance(zip_source, bytes):
            # Validate path structure and signatures now, CRC on a full member read.
            catalog = {}
            directories = set()
            files = set()
            for i, info in enumerate(safe_members):
                if i % 128 == 0:
                    _p(0.15 + 0.80 * i / len(safe_members), "Indexing ZIP members…")
                dest = (session_root / info.filename).resolve()
                relative = dest.relative_to(session_root)
                # Path equality follows the host filesystem's case conventions.
                parents = set(relative.parents)
                if relative == Path(".") or relative in files or relative in directories or parents.intersection(files):
                    skipped.append(f"[conflicting-path] {info.filename}")
                    continue
                try:
                    with zf.open(info, "r") as member:
                        first = member.read(16)
                    if _has_blocked_signature(first):
                        skipped.append(f"[exec-sig] {info.filename}")
                        continue
                except (OSError, EOFError, RuntimeError, ValueError, zipfile.BadZipFile, zlib.error):
                    skipped.append(f"[read-error] {info.filename}")
                    continue
                catalog[relative.as_posix()] = info
                files.add(relative)
                directories.update(parents)
            if not catalog:
                _remove_session_dir(session_path, root_base)
                return ExtractionResult(success=False, error="No readable files found after security screening.", skipped=skipped)
            storage = ZipArchiveStorage(zip_source, session_path, zf, catalog, max_extract_bytes, max_single_bytes)
            _p(1.0, f"Done — {len(catalog):,} files indexed.")
            zip_stack.pop_all()
            return ExtractionResult(success=True, session_id=session_id, session_path=session_path,
                                    total_files=len(catalog), total_bytes=sum(info.file_size for info in catalog.values()),
                                    skipped=skipped, archive_storage=storage)

        total = len(safe_members)
        extracted_count = 0
        extracted_bytes = 0

        for idx, info in enumerate(safe_members):
            _p(
                0.15 + 0.80 * (idx / total),
                f"Extracting {idx + 1:,}/{total:,}: {Path(info.filename).name}",
            )

            dest = (session_root / info.filename).resolve()
            try:
                dest.relative_to(session_root)
            except ValueError:
                skipped.append(f"[traversal] {info.filename}")
                continue

            try:
                with zf.open(info, "r") as member_stream:
                    size, reason = _stream_member(member_stream, dest, extracted_bytes, max_extract_bytes, max_single_bytes)
            except RuntimeError:
                skipped.append(f"[encrypted] {info.filename}")
                continue
            except Exception as exc:
                skipped.append(f"[read-error] {info.filename}: {exc}")
                continue
            if reason:
                if strict_total_limit and reason == 'total-size-exceeded':
                    _remove_session_dir(session_path, root_base)
                    return ExtractionResult(success=False, error='TSF extracted data exceeds the extraction budget.')
                skipped.append(f"[{reason}] {info.filename}")
                continue
            extracted_count += 1
            extracted_bytes += size

    if extracted_count == 0:
        _remove_session_dir(session_path, root_base)
        return ExtractionResult(
            success=False,
            error="No extractable files found after security screening.",
            skipped=skipped,
        )

    _p(1.0, f"Done — {extracted_count:,} files extracted.")

    return ExtractionResult(
        success=True,
        session_id=session_id,
        session_path=session_path,
        total_files=extracted_count,
        total_bytes=extracted_bytes,
        skipped=skipped,
    )


def cleanup_session(session_id: str, *, sessions_root: Path | None = None) -> None:
    """Remove a validated session directory and all its contents safely."""
    if not is_valid_session_id(session_id):
        return
    root_base = _resolve_sessions_root(sessions_root)
    path = root_base / session_id
    if not _remove_session_dir(path, root_base):
        _LOGGER.warning("TSF session directory could not be completely removed: %s", session_id)


def _is_recoverable_tsf_entry(entry: os.DirEntry[str]) -> bool:
    name = entry.name
    if is_valid_session_id(name):
        return entry.is_dir(follow_symlinks=False)
    if name.startswith(_UPLOAD_STAGING_PREFIX):
        return entry.is_file(follow_symlinks=False)
    return False


def cleanup_old_sessions(
    max_age_hours: float = 6.0,
    *,
    sessions_root: Path | None = None,
    exclude_ids: frozenset[str] = frozenset(),
) -> int:
    """Delete unowned/abandoned TSF sessions and stale _upload_* staging files.

    Skips entries protected by an active OS-backed owner lock or symlinks/junctions.
    """
    root_base = _resolve_sessions_root(sessions_root)
    report = recover_orphaned_entries(
        root_base,
        matcher=_is_recoverable_tsf_entry,
        max_age_seconds=max(0.0, max_age_hours * 3600.0),
        exclude_names=exclude_ids,
        skip_if_locked=True,
    )
    if report.failed:
        _LOGGER.warning("Failed to remove %d orphaned TSF entries under %s", len(report.failed), root_base.name)
    return len(report.removed)


def get_session_path(session_id: str, *, sessions_root: Path | None = None) -> Path | None:
    """Return the Path for a validated session if it still exists, else None."""
    if not is_valid_session_id(session_id):
        return None
    root_base = _resolve_sessions_root(sessions_root)
    path = root_base / session_id
    return path if path.is_dir() else None
