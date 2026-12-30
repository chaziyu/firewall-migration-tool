"""TSF extraction session lifecycle, directory browsing, and safe file access."""

from __future__ import annotations

from pathlib import Path
import threading
from typing import TYPE_CHECKING, Any, Callable

from fwmigrate.storage.cleanup import OwnerLock, safe_delete_path, try_acquire_owner_lock
from fwmigrate.tsf.archive_storage import entry_path

from fwmigrate.application.errors import AccessDeniedError, NotFoundError, ValidationError

if TYPE_CHECKING:
    from fwmigrate.tsf.indexer import IndexState


class TsfSessionManager:
    """Manages active TSF sessions, path-safe browsing, and lifecycle cleanup."""

    def __init__(
        self,
        *,
        sessions_root_provider: Callable[[], str | Path | None],
        lock: threading.Lock | None = None,
        on_session_deleted: Callable[[str], None] | None = None,
        on_cleanup_all: Callable[[], None] | None = None,
    ) -> None:
        self._sessions_root_provider = sessions_root_provider
        self.lock = lock or threading.Lock()
        self.active_sessions: set[str] = set()
        self._session_bytes: dict[str, int] = {}
        self._session_locks: dict[str, OwnerLock] = {}
        self._on_session_deleted = on_session_deleted
        self._on_cleanup_all = on_cleanup_all

    def sessions_root(self) -> Path:
        configured = self._sessions_root_provider()
        if configured:
            return Path(configured)
        from fwmigrate.tsf.extractor import DEFAULT_SESSIONS_ROOT

        return DEFAULT_SESSIONS_ROOT

    def validate_session_id(self, session_id: str) -> None:
        from fwmigrate.tsf.extractor import is_valid_session_id

        if not is_valid_session_id(session_id):
            raise ValidationError("Invalid TSF session ID.")

    def resolve_session_dir(self, session_id: str) -> Path | None:
        from fwmigrate.tsf.extractor import is_valid_session_id

        if not is_valid_session_id(session_id):
            return None
        root = self.sessions_root().resolve()
        candidate = (root / session_id).resolve()
        try:
            candidate.relative_to(root)
        except ValueError:
            return None
        return candidate if candidate.is_dir() else None

    def require_index(self, session_id: str) -> IndexState:
        from fwmigrate.tsf.indexer import get_index

        self.validate_session_id(session_id)
        idx = get_index(session_id)
        if idx is None:
            raise NotFoundError("TSF session expired or not found.")
        return idx

    def mark_active(self, session_id: str, total_bytes: int = 0) -> None:
        lock_path = self.sessions_root() / f"{session_id}.owner.lock"
        owner_lock = try_acquire_owner_lock(lock_path)
        with self.lock:
            self.active_sessions.add(session_id)
            self._session_bytes[session_id] = total_bytes
            if owner_lock is not None:
                prev = self._session_locks.pop(session_id, None)
                if prev is not None:
                    prev.release()
                self._session_locks[session_id] = owner_lock

    def recover_orphans(self, *, max_age_hours: float = 0.0) -> int:
        from fwmigrate.tsf.extractor import cleanup_old_sessions

        with self.lock:
            active = frozenset(self.active_sessions)
        return cleanup_old_sessions(
            max_age_hours=max_age_hours,
            sessions_root=self.sessions_root(),
            exclude_ids=active,
        )

    def prune_missing_sessions(self):
        for sid in tuple(self.active_sessions):
            if self.resolve_session_dir(sid) is None:
                self.delete_session(sid)

    def archive_storages(self):
        from fwmigrate.tsf.indexer import get_index

        for sid in tuple(self.active_sessions):
            index = get_index(sid)
            if index is not None and index.storage is not None:
                yield index.storage

    def retained_bytes(self) -> int:
        with self.lock:
            return sum(self._session_bytes.values())

    def delete_session(self, session_id: str) -> None:
        from fwmigrate.tsf.extractor import cleanup_session
        from fwmigrate.tsf.indexer import drop_index

        self.validate_session_id(session_id)
        drop_index(session_id)
        root = self.sessions_root()
        cleanup_session(session_id, sessions_root=root)
        # Fallback: remove directly if sessions_root resolved differently
        session_dir = self.resolve_session_dir(session_id)
        if session_dir is not None and session_dir.exists():
            safe_delete_path(session_dir, allowed_root=root)
        with self.lock:
            self.active_sessions.discard(session_id)
            self._session_bytes.pop(session_id, None)
            lock = self._session_locks.pop(session_id, None)
        if lock is not None:
            lock.release(remove_file=True)
        if self._on_session_deleted is not None:
            self._on_session_deleted(session_id)

    def cleanup_all(self) -> None:
        with self.lock:
            session_ids = list(self.active_sessions)
            locks = dict(self._session_locks)
            self.active_sessions.clear()
            self._session_bytes.clear()
            self._session_locks.clear()
        if self._on_cleanup_all is not None:
            self._on_cleanup_all()
        if not session_ids and not locks:
            return
        from fwmigrate.tsf.extractor import cleanup_session
        from fwmigrate.tsf.indexer import drop_index

        root = self.sessions_root()
        for sid in session_ids:
            drop_index(sid)
            cleanup_session(sid, sessions_root=root)
            lock = locks.pop(sid, None)
            if lock is not None:
                lock.release(remove_file=True)
        for lock in locks.values():
            lock.release(remove_file=True)

    def get_status(self, session_id: str) -> dict[str, Any]:
        idx = self.require_index(session_id)
        return {
            "success": True,
            "total_files": len(idx.file_index),
            "content_ready": idx.content_ready,
            "content_progress": idx.content_progress,
            "content_error": idx.content_error,
        }

    def list_files(self, session_id: str) -> dict[str, Any]:
        idx = self.require_index(session_id)
        paths = sorted(idx.file_index.keys())[:5000]
        return {"success": True, "files": paths, "total": len(idx.file_index)}

    def list_tree(self, session_id: str, rel_path: str = "") -> dict[str, Any]:
        from fwmigrate.tsf.file_preview import human_size
        from fwmigrate.tsf.indexer import list_dir

        idx = self.require_index(session_id)
        dirs, files = list_dir(idx, rel_path)
        return {
            "success": True,
            "path": rel_path,
            "dirs": dirs,
            "files": [
                {
                    "rel_path": f.rel_path,
                    "name": f.name,
                    "size_bytes": f.size_bytes,
                    "size_human": human_size(f.size_bytes),
                    "is_text": f.is_text,
                }
                for f in files
            ],
        }

    def preview_file(
        self,
        session_id: str,
        rel_path: str,
        *,
        page: int = 0,
        jump_line: int = 0,
    ) -> dict[str, Any]:
        from fwmigrate.tsf.file_preview import human_size, page_containing_line, read_page

        idx = self.require_index(session_id)
        entry = idx.file_index.get(rel_path)
        if entry is None:
            raise NotFoundError("File not found in TSF archive.")

        res = idx.preview(entry)
        if not res.success:
            return {
                "success": False,
                "rel_path": entry.rel_path,
                "is_binary": res.is_binary,
                "error": res.error,
                "size_human": human_size(entry.size_bytes),
            }

        target_page = page_containing_line(res, jump_line) if jump_line > 0 else page
        target_page = max(0, min(target_page, max(0, res.total_pages - 1)))
        lines = read_page(res, target_page)
        return {
            "success": True,
            "rel_path": entry.rel_path,
            "size_human": human_size(res.file_size_bytes),
            "truncated": res.truncated,
            "total_lines": res.total_lines,
            "total_pages": res.total_pages,
            "page": target_page,
            "lines": [[ln, txt] for ln, txt in lines],
        }

    def resolve_download_file(self, session_id: str, rel_path: str) -> tuple[Path, str]:
        idx = self.require_index(session_id)
        entry = idx.file_index.get(rel_path)
        if entry is None:
            raise NotFoundError("File not found.")
        try:
            resolved = entry_path(entry).resolve()
            resolved.relative_to(idx.session_root.resolve())
        except (OSError, ValueError) as exc:
            raise AccessDeniedError("File path is outside session root.") from exc
        if not resolved.is_file():
            raise NotFoundError("File not found.")
        return resolved, entry.name
