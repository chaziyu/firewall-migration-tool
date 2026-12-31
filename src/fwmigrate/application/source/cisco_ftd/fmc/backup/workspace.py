"""Bounded, process-local workspace for a single experimental FMC backup.

Uploaded archives exist in private temporary storage until explicit deletion,
expiry or shutdown. Authorized mounted archives remain caller-owned and read-only.
Only one selected analysis is retained, inaccessible to ordinary source or
migration endpoints.
"""
from __future__ import annotations

import hashlib
import logging
import secrets
import shutil
import tempfile
import threading
import time
from pathlib import Path

from fwmigrate.application.contracts import AnalysisResult
from fwmigrate.collection.contracts import CollectionError, CollectionStatus
from fwmigrate.collection.cisco_ftd.fmc.backup.archive import BackupLimits, file_identity, recommended_cli
from fwmigrate.storage.cleanup import recover_orphaned_entries, safe_delete_path, try_acquire_owner_lock
from fwmigrate.storage.lifecycle import SESSION_IDLE_TTL_SECONDS, is_expired, refresh_expiry

_LOGGER = logging.getLogger(__name__)
MAX_ARCHIVE_BYTES = BackupLimits().archive_bytes
_CHUNK = 1024 * 1024
_TTL_SECONDS = SESSION_IDLE_TTL_SECONDS
_UPLOAD_DIR_PREFIX = "fwmigrate-fmc-upload-"


def cleanup_stale_upload_dirs(max_age_seconds=_TTL_SECONDS, *, temp_dir=None, exclude=None):
    """Best-effort removal of orphaned FMC upload temp directories without active owner locks."""
    root = Path(temp_dir) if temp_dir is not None else Path(tempfile.gettempdir())
    exclude_names = frozenset({Path(exclude).name}) if exclude is not None else frozenset()
    report = recover_orphaned_entries(
        root,
        matcher=lambda entry: entry.name.startswith(_UPLOAD_DIR_PREFIX) and entry.is_dir(follow_symlinks=False),
        max_age_seconds=max(0, max_age_seconds),
        exclude_names=exclude_names,
        skip_if_locked=True,
    )
    if report.failed:
        _LOGGER.warning("Failed to remove %d orphaned FMC upload directories", len(report.failed))
    return len(report.removed)


class BackupWorkspace:
    def __init__(
        self,
        ttl_seconds=_TTL_SECONDS,
        *,
        threaded_expiry=True,
        clock=time.monotonic,
        staging_root=None,
    ):
        self._lock = threading.RLock()
        self._ttl = ttl_seconds
        self._clock = clock
        self._staging_root = Path(staging_root) if staging_root is not None else None
        self._threaded_expiry = threaded_expiry
        self._deadline = None
        self._timer = None
        self._expiry_generation = 0
        self._directory = None
        self._owner_lock = None
        self._path = None
        self._owner = None
        self._token = None
        self._catalog = None
        self._digest = None
        self._entry = None
        self._selection = None
        self._search_index = None
        self._archive_metadata = {}
        self._upload = None

    def _clear(self):
        self._expiry_generation += 1
        self._deadline = None
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        if self._directory is not None:
            dir_path = Path(self._directory)
            self._directory = None
            deleted = safe_delete_path(dir_path, allowed_root=dir_path.parent)
            if not deleted:
                _LOGGER.warning("FMC upload directory could not be completely removed: %s", dir_path.name)
            if self._owner_lock is not None:
                self._owner_lock.release(remove_file=deleted)
                self._owner_lock = None
        elif self._owner_lock is not None:
            self._owner_lock.release(remove_file=True)
            self._owner_lock = None
        self._owner = self._token = self._catalog = self._digest = self._entry = self._path = None
        self._selection = None
        self._search_index = None
        self._archive_metadata = {}
        self._upload = None

    def clear(self):
        with self._lock:
            self._clear()

    def _expire(self, token, generation):
        with self._lock:
            if self._token == token and self._expiry_generation == generation:
                self._clear()

    def _refresh(self):
        if self._ttl is None:
            return
        self._deadline = refresh_expiry(self._clock(), self._ttl)
        if not self._threaded_expiry:
            return
        if self._timer is not None:
            self._timer.cancel()
        self._expiry_generation += 1
        self._timer = threading.Timer(self._ttl, self._expire, args=(self._token, self._expiry_generation))
        self._timer.daemon = True
        self._timer.start()

    def expire_if_needed(self):
        with self._lock:
            if self._deadline is not None and is_expired(self._deadline, self._clock()):
                self._clear()

    def touch(self, owner):
        """Refresh the live workspace deadline only if owned by owner and not expired."""
        with self._lock:
            self.expire_if_needed()
            if not owner or self._owner != owner or self._token is None:
                return False
            self._refresh()
            return True

    def clear_owner(self, owner):
        """Clear the workspace only if owned by owner."""
        with self._lock:
            if owner and self._owner == owner:
                self._clear()
                return True
            return False

    def active_path(self):
        self.expire_if_needed()
        return str(self._path) if self._path is not None else None

    def _authorize(self, owner, token):
        self.expire_if_needed()
        if not owner or not isinstance(token, str) or owner != self._owner or token != self._token:
            raise CollectionError("FMC backup workspace expired or unavailable. Upload the backup again.")

    def _index_and_register(self, path, *, progress=None, expected_identity=None, operation=None):
        """Index a validated archive file and publish its revision catalog."""
        from .profile import discover_backup

        if operation is not None:
            progress = operation.update
            progress("indexing", None)
        self._catalog, revisions = discover_backup(
            path,
            progress=progress,
            checkpoint=operation.check if operation else None,
        )
        if expected_identity is not None and self._catalog.file_identity != expected_identity:
            raise CollectionError("Selected FMC backup changed during indexing.")
        if operation is not None:
            operation.check()
        self._refresh()
        return {
            "backup_id": self._token,
            "revisions": revisions,
            "archive_groups": self._catalog.archive_group_count,
        }

    def stage(self, owner, stream, size, *, total=None, offset=0, token=None, operation=None):
        total = size if total is None else total
        if (not owner or not isinstance(size, int) or not 0 < size <= total <= MAX_ARCHIVE_BYTES
                or offset < 0 or offset + size > total):
            raise CollectionError("FMC backup size is invalid or exceeds the archive limit.")
        with self._lock:
            self.expire_if_needed()
            if self._owner is not None and self._owner != owner:
                raise CollectionError("Another local FMC backup workspace is active.")
            if offset:
                self._authorize(owner, token)
                if self._upload is None or self._upload[:2] != (total, offset):
                    raise CollectionError("Unexpected FMC backup chunk. Upload the backup again.")
            else:
                if token is not None:
                    raise CollectionError("Unexpected FMC backup upload token.")
                self._clear()
                self._owner, self._token = owner, secrets.token_urlsafe(32)
            try:
                if offset == 0:
                    cleanup_stale_upload_dirs(max(_TTL_SECONDS, self._ttl or 0), temp_dir=self._staging_root)
                    if self._staging_root is not None:
                        self._staging_root.mkdir(parents=True, exist_ok=True)
                    dir_path = Path(tempfile.mkdtemp(prefix=_UPLOAD_DIR_PREFIX, dir=self._staging_root))
                    self._directory = dir_path
                    self._owner_lock = try_acquire_owner_lock(dir_path.parent / f"{dir_path.name}.owner.lock")
                    if shutil.disk_usage(dir_path).free < total + 384 * 1024**2:
                        raise CollectionError("Insufficient temporary disk space for FMC backup.")
                    self._upload = (total, 0, hashlib.sha256())
                path = Path(self._directory) / "source.tar"
                digest = self._upload[2]
                remaining = size
                with path.open("ab" if offset else "xb") as output:
                    if output.tell() != offset:
                        raise CollectionError("FMC archive offset changed during upload.")
                    while remaining:
                        if operation is not None:
                            operation.update("uploading", (offset + size - remaining) / total)
                        chunk = stream.read(min(_CHUNK, remaining))
                        if not chunk or len(chunk) > remaining:
                            raise CollectionError("FMC backup upload is truncated.")
                        output.write(chunk)
                        digest.update(chunk)
                        remaining -= len(chunk)
                if operation is not None:
                    operation.check()
                if offset + size != total:
                    self._upload = (total, offset + size, digest)
                    self._refresh()
                    return {"upload_id": self._token, "next_offset": offset + size}
                self._upload = None
                self._digest = digest.hexdigest()
                self._path = path
                return self._index_and_register(path, operation=operation)
            except BaseException:
                self._clear()
                raise

    def stage_mounted(self, owner, path, *, max_bytes, progress=None,
                      expected_identity=None, operation=None):
        """Index a caller-owned, read-only local mount without copying the archive."""
        path = Path(path)
        if not owner or not path.is_file() or not 0 < path.stat().st_size <= max_bytes:
            raise CollectionError("FMC backup size is invalid or exceeds the archive limit.")
        if expected_identity is not None and file_identity(path) != expected_identity:
            raise CollectionError("Selected FMC backup changed since registration.")
        with self._lock:
            self.expire_if_needed()
            if self._owner is not None and self._owner != owner:
                raise CollectionError("Another local FMC backup workspace is active.")
            self._clear()
            self._owner, self._token = owner, secrets.token_urlsafe(32)
            self._path = path
            # A unique mount identity binds evidence to this workspace lifetime.
            self._digest = hashlib.sha256(self._token.encode()).hexdigest()
            try:
                return self._index_and_register(
                    path,
                    progress=progress,
                    expected_identity=expected_identity,
                    operation=operation,
                )
            except BaseException:
                self._clear()
                raise

    def _verify_archive(self):
        try:
            valid = (self._path is not None and self._catalog is not None
                     and file_identity(self._path) == self._catalog.file_identity)
        except OSError:
            valid = False
        if not valid:
            self._clear()
            raise CollectionError("FMC backup changed or is unavailable. Select it again.")

    def select(self, owner, token, archive_id, revision, cli_member=None, *, operation=None):
        with self._lock:
            self._authorize(owner, token)
            self._verify_archive()
            if operation is not None:
                operation.update("extracting", None)
            selection = (archive_id, revision, cli_member)
            if self._entry is not None and self._selection == selection:
                self._refresh()
                return self._entry
            if self._path is None:
                raise CollectionError("FMC backup archive is unavailable.")
            selected = self._catalog.select(archive_id, revision)
            if cli_member not in (None, '') and cli_member not in selected.cli_candidates:
                raise CollectionError("Choose an indexed CLI candidate from the selected revision.")
            path = self._path
            try:
                from .workflow import analyze_backup_revision

                # Do not retain the previous model while mapping a new revision.
                self._entry = None
                self._selection = None
                self._search_index = None
                timings = {}
                analysis = analyze_backup_revision(
                    path, self._catalog, archive_id, revision, cli_member=cli_member,
                    archive_metadata=self._archive_metadata, timings=timings,
                    attach_device_inventory_candidate=True,
                    progress=operation.update if operation else None,
                    checkpoint=operation.check if operation else None,
                )
                self._verify_archive()
                auto_member, _ = recommended_cli(selected)
                digest = hashlib.sha256(
                    f"fmc-backup-v1:{self._digest}:{archive_id}:{revision}:{cli_member if cli_member is not None else auto_member or selected.manifest_cli_candidate or ''}".encode()
                ).hexdigest()
                metadata = analysis.config.source_metadata
                name = f"FMC backup {metadata.get('device_name') or archive_id} / revision {revision}"
                evidence = {"vendor": "cisco_ftd", "source_text": "", "source_name": name,
                            "format": "fmc-backup-session-v1", "backup_id": token,
                            "backup_revision_token": secrets.token_urlsafe(24),
                            "warnings": ["Archived configuration subset; deployment and completeness unverified."]}
                self._entry = AnalysisResult("cisco_ftd", digest, analysis, name,
                                             CollectionStatus.PARTIAL, evidence)
                self._selection = selection
                self._refresh()
                return self._entry
            except BaseException:
                # A failed revision must not invalidate the staged archive.
                self._entry = None
                self._selection = None
                self._search_index = None
                self._refresh()
                raise

    def analysis(self, owner, token, revision_token):
        with self._lock:
            self._authorize(owner, token)
            self._verify_archive()
            if self._entry is None or revision_token != (self._entry.evidence or {}).get("backup_revision_token"):
                raise CollectionError("Select the current FMC backup revision first.")
            self._refresh()
            return self._entry

    def search(self, owner, token, revision_token, query):
        """Search only the authorized current selection, under the workspace lock."""
        from fwmigrate.vendors.cisco_ftd.where_used import FTDSearchIndex

        with self._lock:
            entry = self.analysis(owner, token, revision_token)
            if self._search_index is None:
                self._search_index = FTDSearchIndex(entry.analysis.config, entry.analysis.derived)
            return self._search_index.search(query)

    def delete(self, owner, token):
        with self._lock:
            if owner and owner == self._owner and token == self._token:
                self._clear()
