"""Guarded filesystem deletion, OS-backed ownership locks, and orphan recovery."""

from __future__ import annotations

from dataclasses import dataclass, field
import logging
import os
from pathlib import Path
import stat
import sys
import time
from typing import Callable

_LOGGER = logging.getLogger(__name__)
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


@dataclass
class RecoveryReport:
    """Summary of a bounded orphan recovery scan."""

    removed: list[str] = field(default_factory=list)
    skipped_active: list[str] = field(default_factory=list)
    skipped_unsafe: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)


def is_reparse_point_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink, Windows junction, or other reparse point."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT:
        return True
    return False


def is_contained_in(path: Path, allowed_root: Path) -> bool:
    """Return True if path is strictly contained within allowed_root with no traversal."""
    try:
        root_resolved = allowed_root.resolve(strict=False)
        path_resolved = path.resolve(strict=False)
        if path_resolved == root_resolved:
            return False
        path_resolved.relative_to(root_resolved)
    except (OSError, ValueError):
        return False
    return True


def _clear_readonly(path: Path) -> None:
    try:
        st = os.lstat(path)
        if not stat.S_ISLNK(st.st_mode):
            os.chmod(path, st.st_mode | stat.S_IWUSR)
    except OSError:
        pass


def _delete_tree_no_follow(target: Path) -> None:
    """Delete a directory tree bottom-up without following symlinks or junctions."""
    stack: list[tuple[Path, bool]] = [(target, False)]
    while stack:
        current, visited = stack.pop()
        if visited:
            _clear_readonly(current)
            try:
                os.rmdir(current)
            except FileNotFoundError:
                pass
            continue
        if is_reparse_point_or_symlink(current):
            raise PermissionError(f"Refusing to traverse symlink or reparse point: {current}")
        stack.append((current, True))
        with os.scandir(current) as entries:
            for entry in entries:
                entry_path = Path(entry.path)
                try:
                    st = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                is_reparse = bool(getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)
                if stat.S_ISLNK(st.st_mode) or is_reparse:
                    try:
                        os.unlink(entry_path)
                    except OSError:
                        # A junction to a directory on Windows is removed with rmdir.
                        os.rmdir(entry_path)
                elif stat.S_ISDIR(st.st_mode):
                    stack.append((entry_path, False))
                else:
                    _clear_readonly(entry_path)
                    try:
                        os.unlink(entry_path)
                    except FileNotFoundError:
                        pass


def safe_delete_path(path: Path, *, allowed_root: Path) -> bool:
    """Idempotently delete path only if strictly inside allowed_root and not a link/reparse point.

    Returns True only if the path does not exist after the call.
    Actual deletion failures are logged and return False.
    """
    if not is_contained_in(path, allowed_root):
        _LOGGER.warning("Refusing to delete path outside managed root: %s", path.name)
        return False

    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError as exc:
        _LOGGER.warning("Cannot stat temporary path %s for deletion: %s", path.name, exc)
        return False

    if stat.S_ISLNK(st.st_mode) or (getattr(st, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT):
        _LOGGER.warning("Refusing to delete symlink or reparse point: %s", path.name)
        return False

    # Verify no ancestor between allowed_root and path is a symlink/reparse point.
    try:
        root_resolved = allowed_root.resolve(strict=False)
        rel_parts = path.resolve(strict=False).relative_to(root_resolved).parts
        cursor = root_resolved
        for part in rel_parts[:-1]:
            cursor = cursor / part
            if is_reparse_point_or_symlink(cursor):
                _LOGGER.warning("Refusing to delete under symlink/reparse parent: %s", path.name)
                return False
    except (OSError, ValueError):
        return False

    try:
        if stat.S_ISDIR(st.st_mode):
            _delete_tree_no_follow(path)
        else:
            _clear_readonly(path)
            os.unlink(path)
    except FileNotFoundError:
        return True
    except OSError as exc:
        _LOGGER.warning("Failed to delete temporary path %s: %s", path.name, exc)
        return False

    try:
        os.lstat(path)
        _LOGGER.warning("Temporary path still exists after deletion attempt: %s", path.name)
        return False
    except FileNotFoundError:
        return True
    except OSError as exc:
        _LOGGER.warning("Cannot verify deletion of %s: %s", path.name, exc)
        return False


class OwnerLock:
    """Best-effort OS-backed non-blocking exclusive advisory file lock."""

    def __init__(self, path: Path, handle) -> None:
        self.path = path
        self._handle = handle
        self._released = False

    def release(self, *, remove_file: bool = False) -> None:
        if self._released:
            return
        self._released = True
        handle = self._handle
        self._handle = None
        if handle is not None:
            try:
                _unlock_file(handle)
            except OSError:
                pass
            try:
                handle.close()
            except OSError:
                pass
        if remove_file:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                pass

    def __enter__(self) -> OwnerLock:
        return self

    def __exit__(self, *_exc) -> None:
        self.release()


def _lock_file_nonblocking(handle) -> bool:
    if sys.platform == "win32":
        import msvcrt

        try:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False
    if sys.platform == "emscripten":
        return True
    try:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return True
    except ImportError:
        return True
    except OSError:
        return False


def _unlock_file(handle) -> None:
    if sys.platform == "win32":
        import msvcrt

        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    elif sys.platform != "emscripten":
        try:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except ImportError:
            pass


def try_acquire_owner_lock(lock_path: Path) -> OwnerLock | None:
    """Acquire an exclusive non-blocking lock on lock_path, or return None if held."""
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = lock_path.open("a+b")
    except OSError:
        return None
    try:
        if handle.tell() == 0:
            handle.write(b"1")
            handle.flush()
    except OSError:
        pass
    if not _lock_file_nonblocking(handle):
        try:
            handle.close()
        except OSError:
            pass
        return None
    return OwnerLock(lock_path, handle)


def recover_orphaned_entries(
    root: Path,
    *,
    matcher: Callable[[os.DirEntry[str]], bool] | None = None,
    max_age_seconds: float = 0.0,
    exclude_names: frozenset[str] = frozenset(),
    lock_for: Callable[[Path], Path] | None = None,
    skip_if_locked: bool = True,
) -> RecoveryReport:
    """Scan a single managed root and remove confirmed orphaned entries safely.

    Never scans outside `root`, never traverses symlinks/reparse points, and
    never deletes an entry whose OS-backed owner lock is held.
    """
    report = RecoveryReport()
    if not root.exists():
        return report
    if is_reparse_point_or_symlink(root):
        report.skipped_unsafe.append(root.name)
        return report
    try:
        entries = list(os.scandir(root))
    except OSError as exc:
        _LOGGER.warning("Cannot scan managed temporary root %s: %s", root.name, exc)
        return report

    now = time.time()
    for entry in entries:
        name = entry.name
        if name in exclude_names or name.endswith(".owner.lock"):
            continue
        if matcher is not None and not matcher(entry):
            continue
        target = Path(entry.path)
        if not is_contained_in(target, root) or is_reparse_point_or_symlink(target):
            report.skipped_unsafe.append(name)
            continue
        try:
            st = entry.stat(follow_symlinks=False)
        except FileNotFoundError:
            continue
        except OSError:
            report.skipped_unsafe.append(name)
            continue

        lock: OwnerLock | None = None
        lock_path = lock_for(target) if lock_for is not None else root / f"{name}.owner.lock"
        if skip_if_locked:
            lock = try_acquire_owner_lock(lock_path)
            if lock is None:
                report.skipped_active.append(name)
                continue

        try:
            if max_age_seconds > 0 and (now - st.st_mtime) < max_age_seconds:
                report.skipped_active.append(name)
                continue
            if safe_delete_path(target, allowed_root=root):
                report.removed.append(name)
            else:
                report.failed.append(name)
        finally:
            if lock is not None:
                remove_lock = name in report.removed
                lock.release(remove_file=remove_lock)

    return report
