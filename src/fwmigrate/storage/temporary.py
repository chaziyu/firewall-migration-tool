"""Unified session- and task-scoped temporary storage lifecycle management."""

from __future__ import annotations

from contextlib import contextmanager
import logging
from pathlib import Path
import re
import tempfile
import threading
from typing import Callable, Iterator
import uuid

from .cleanup import (
    OwnerLock,
    RecoveryReport,
    is_contained_in,
    recover_orphaned_entries,
    safe_delete_path,
    try_acquire_owner_lock,
)

_LOGGER = logging.getLogger(__name__)
_SESSION_ID_RE = re.compile(r"^[0-9a-f]{32}$")
VALID_CATEGORIES: frozenset[str] = frozenset({
    "uploads",
    "extraction",
    "analysis",
    "conversion",
    "exports",
})

DEFAULT_TEMP_ROOT = Path(tempfile.gettempdir()) / "fwmigrate-temp"


def is_valid_temp_id(value: str) -> bool:
    """Return True if value is a strict 32-char lowercase hex identifier."""
    return isinstance(value, str) and bool(_SESSION_ID_RE.fullmatch(value))


class TemporaryResource:
    """Tracked temporary file or directory with reference-counted safe disposal."""

    def __init__(
        self,
        *,
        path: Path,
        allowed_root: Path,
        session_id: str,
        category: str,
        on_close: Callable[[], None] | None = None,
    ) -> None:
        self.path = path
        self.allowed_root = allowed_root
        self.session_id = session_id
        self.category = category
        self._lock = threading.Lock()
        self._active_users = 0
        self._closing = False
        self._pending_delete = False
        self._deleted = False
        self._close_callbacks: list[Callable[[], None]] = []
        if on_close is not None:
            self._close_callbacks.append(on_close)

    @property
    def deleted(self) -> bool:
        with self._lock:
            return self._deleted

    @property
    def pending_delete(self) -> bool:
        with self._lock:
            return self._pending_delete

    @property
    def active_users(self) -> int:
        with self._lock:
            return self._active_users

    def add_close_callback(self, callback: Callable[[], None]) -> None:
        with self._lock:
            self._close_callbacks.append(callback)

    @contextmanager
    def use(self) -> Iterator[Path]:
        """Register an active reader/user; last exit retries deferred deletion."""
        with self._lock:
            if self._closing or self._deleted:
                raise RuntimeError("Temporary resource is closing or already released.")
            self._active_users += 1
        try:
            yield self.path
        finally:
            should_dispose = False
            with self._lock:
                self._active_users -= 1
                if self._active_users == 0 and self._pending_delete and not self._deleted:
                    should_dispose = True
            if should_dispose:
                self._dispose()

    def release(self) -> bool:
        """Prevent new users and delete immediately when idle (or defer to last user)."""
        with self._lock:
            self._closing = True
            if self._deleted:
                return True
            if self._active_users > 0:
                self._pending_delete = True
                return False
        return self._dispose()

    def _dispose(self) -> bool:
        with self._lock:
            callbacks = list(self._close_callbacks)
            self._close_callbacks.clear()
        for callback in callbacks:
            try:
                callback()
            except Exception as exc:
                _LOGGER.warning("Error closing handle for %s: %s", self.path.name, exc)
        ok = safe_delete_path(self.path, allowed_root=self.allowed_root)
        with self._lock:
            if ok:
                self._deleted = True
                self._pending_delete = False
            else:
                self._pending_delete = True
        return ok


class TaskScope:
    """Context manager releasing all task-owned resources unless promoted to session."""

    def __init__(self, storage: TemporaryStorage, session_id: str) -> None:
        self._storage = storage
        self.session_id = session_id
        self._resources: list[TemporaryResource] = []
        self._transferred: set[int] = set()

    def create_dir(self, category: str = "extraction", name: str | None = None) -> TemporaryResource:
        resource = self._storage.create(self.session_id, category, name=name)
        self._resources.append(resource)
        return resource

    def create_file(self, category: str = "uploads", filename: str | None = None) -> TemporaryResource:
        resource = self._storage.create_file(self.session_id, category, filename=filename)
        self._resources.append(resource)
        return resource

    def transfer_to_session(self, *resources: TemporaryResource) -> None:
        for res in resources:
            self._transferred.add(id(res))

    def __enter__(self) -> TaskScope:
        return self

    def __exit__(self, *_exc) -> None:
        for res in reversed(self._resources):
            if id(res) not in self._transferred:
                self._storage.release(res)


class CandidateSession:
    """Creates a provisional session disposed automatically unless committed."""

    def __init__(self, storage: TemporaryStorage, session_id: str) -> None:
        self._storage = storage
        self.session_id = session_id
        self._committed = False

    def commit(self) -> None:
        self._committed = True

    def __enter__(self) -> CandidateSession:
        return self

    def __exit__(self, exc_type, _exc, _tb) -> None:
        if exc_type is not None or not self._committed:
            self._storage.close(self.session_id)


class TemporaryStorage:
    """Owns session-scoped temporary directories under a single managed root."""

    def __init__(self, root: Path | None = None) -> None:
        self.root = Path(root) if root is not None else DEFAULT_TEMP_ROOT
        self.sessions_root = self.root / "sessions"
        self._lock = threading.RLock()
        self._session_locks: dict[str, OwnerLock] = {}
        self._resources: dict[str, list[TemporaryResource]] = {}

    def _validate_session_id(self, session_id: str) -> str:
        if not is_valid_temp_id(session_id):
            raise ValueError("Invalid temporary session ID.")
        return session_id

    def _validate_category(self, category: str) -> str:
        if category not in VALID_CATEGORIES:
            raise ValueError(f"Unsupported temporary storage category: {category!r}")
        return category

    def _ensure_session_dir(self, session_id: str) -> Path:
        self._validate_session_id(session_id)
        self.sessions_root.mkdir(parents=True, exist_ok=True)
        session_dir = self.sessions_root / session_id
        if not is_contained_in(session_dir, self.sessions_root):
            raise ValueError("Session directory escapes managed root.")
        session_dir.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if session_id not in self._session_locks:
                lock = try_acquire_owner_lock(self.sessions_root / f"{session_id}.owner.lock")
                if lock is not None:
                    self._session_locks[session_id] = lock
            self._resources.setdefault(session_id, [])
        return session_dir

    def new_session_id(self) -> str:
        return uuid.uuid4().hex

    def session_dir(self, session_id: str) -> Path:
        return self._ensure_session_dir(session_id)

    def create(self, session_id: str, category: str, *, name: str | None = None) -> TemporaryResource:
        self._validate_category(category)
        base = self._ensure_session_dir(session_id) / category
        base.mkdir(parents=True, exist_ok=True)
        entry_name = name if name is not None else uuid.uuid4().hex
        if not entry_name or "/" in entry_name or "\\" in entry_name or entry_name in {".", ".."}:
            raise ValueError("Invalid temporary directory name.")
        target = base / entry_name
        if not is_contained_in(target, self.sessions_root):
            raise ValueError("Temporary resource escapes managed root.")
        target.mkdir(parents=True, exist_ok=True)
        resource = TemporaryResource(
            path=target,
            allowed_root=self.sessions_root,
            session_id=session_id,
            category=category,
        )
        with self._lock:
            self._resources.setdefault(session_id, []).append(resource)
        return resource

    def create_file(
        self,
        session_id: str,
        category: str,
        *,
        filename: str | None = None,
    ) -> TemporaryResource:
        self._validate_category(category)
        base = self._ensure_session_dir(session_id) / category
        base.mkdir(parents=True, exist_ok=True)
        safe_name = Path(filename).name if filename else f"{uuid.uuid4().hex}.tmp"
        if not safe_name or safe_name in {".", ".."}:
            raise ValueError("Invalid temporary filename.")
        target = base / safe_name
        if not is_contained_in(target, self.sessions_root):
            raise ValueError("Temporary file escapes managed root.")
        resource = TemporaryResource(
            path=target,
            allowed_root=self.sessions_root,
            session_id=session_id,
            category=category,
        )
        with self._lock:
            self._resources.setdefault(session_id, []).append(resource)
        return resource

    def task_scope(self, session_id: str) -> TaskScope:
        self._validate_session_id(session_id)
        return TaskScope(self, session_id)

    def candidate_session(self) -> CandidateSession:
        return CandidateSession(self, self.new_session_id())

    def release(self, resource: TemporaryResource) -> bool:
        ok = resource.release()
        if ok:
            with self._lock:
                items = self._resources.get(resource.session_id)
                if items and resource in items:
                    items.remove(resource)
        return ok

    def replace(self, old_resource: TemporaryResource | None, new_resource: TemporaryResource) -> bool:
        """Keep old_resource until new_resource exists, then release old_resource."""
        if not new_resource.path.exists():
            raise ValueError("Replacement resource does not exist.")
        if old_resource is None:
            return True
        return self.release(old_resource)

    def close(self, session_id: str) -> bool:
        """Release all resources owned by session_id and remove its session directory."""
        self._validate_session_id(session_id)
        with self._lock:
            resources = list(self._resources.get(session_id, ()))
        all_ok = True
        for resource in reversed(resources):
            if not resource.release():
                all_ok = False
        if not all_ok:
            return False
        session_path = self.sessions_root / session_id
        deleted = safe_delete_path(session_path, allowed_root=self.sessions_root)
        with self._lock:
            if deleted:
                self._resources.pop(session_id, None)
                lock = self._session_locks.pop(session_id, None)
                if lock is not None:
                    lock.release(remove_file=True)
        return deleted

    def close_all(self) -> bool:
        with self._lock:
            session_ids = sorted(set(self._resources.keys()) | set(self._session_locks.keys()))
        all_ok = True
        for sid in session_ids:
            if not self.close(sid):
                all_ok = False
        return all_ok

    def recover(self, *, max_age_seconds: float = 0.0) -> RecoveryReport:
        """Recover orphaned session directories not locked by any live process."""
        with self._lock:
            active_names = frozenset(self._session_locks.keys())
        return recover_orphaned_entries(
            self.sessions_root,
            matcher=lambda entry: _SESSION_ID_RE.fullmatch(entry.name) is not None,
            max_age_seconds=max_age_seconds,
            exclude_names=active_names,
            skip_if_locked=True,
        )
