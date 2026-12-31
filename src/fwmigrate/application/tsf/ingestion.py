"""Bounded TSF archive upload validation, staging, extraction, and indexing."""

from __future__ import annotations

import logging
from pathlib import Path
import threading
from typing import Any
import uuid

from fwmigrate.application.errors import SourceLimitError, ValidationError
from fwmigrate.application.tsf.jobs import TsfJobTracker
from fwmigrate.application.tsf.sessions import TsfSessionManager
from fwmigrate.storage.cleanup import try_acquire_owner_lock

_LOGGER = logging.getLogger(__name__)

SUPPORTED_TSF_SUFFIXES: tuple[str, ...] = (".tar.gz", ".tgz", ".zip")


class TsfBusyError(Exception):
    """Raised when concurrent TSF extraction/indexing slots are saturated."""


def tsf_suffix(filename: str) -> str | None:
    lowered = filename.lower()
    for suffix in SUPPORTED_TSF_SUFFIXES:
        if lowered.endswith(suffix):
            return suffix
    return None


class TsfIngestionService:
    """Validates TSF uploads, enforces archive limits, and starts background indexing."""

    def __init__(
        self,
        sessions: TsfSessionManager,
        jobs: TsfJobTracker,
        *,
        max_concurrent_jobs: int | None = None,
        threaded: bool = True,
        parallel_search: bool | None = None,
        extraction_limits: dict | None = None,
    ) -> None:
        self._sessions = sessions
        self._jobs = jobs
        self._threaded = bool(threaded)
        self._parallel_search = self._threaded if parallel_search is None else bool(parallel_search)
        self._extraction_limits = dict(extraction_limits or {})
        if max_concurrent_jobs is not None and max_concurrent_jobs < 1:
            raise ValueError("max_concurrent_jobs must be positive")
        self._semaphore = (
            threading.BoundedSemaphore(max_concurrent_jobs)
            if max_concurrent_jobs is not None
            else None
        )

    def _process_archive(
        self,
        *,
        job_id: str,
        source: Any,
        desktop_mode: bool,
        max_zip_mb: int,
        sessions_root: Path,
        extraction_limits: dict[str, Any],
        cleanup_staging: Any,
        release_slot: Any,
        progress: Any = None,
        parallel_search: bool = True,
    ) -> None:
        """Single synchronous TSF archive processing body shared by inline and threaded execution."""
        from fwmigrate.tsf.extractor import cleanup_session, extract_desktop_archive, validate_and_extract
        from fwmigrate.tsf.indexer import build_file_index, drop_index, start_content_indexing

        def _progress(fraction, message):
            self._jobs.update_progress(job_id, fraction, message)
            if progress is not None:
                progress("tsf_extracting", fraction)

        try:
            try:
                extract = extract_desktop_archive if desktop_mode else validate_and_extract
                result = extract(
                    source,
                    progress_cb=_progress,
                    max_zip_mb=max_zip_mb,
                    sessions_root=sessions_root,
                    **extraction_limits,
                )
            except Exception as exc:
                error = "Could not read the selected TSF archive." if desktop_mode else str(exc)
                self._jobs.fail_job(job_id, error or "TSF extraction failed.")
                return
            finally:
                cleanup_staging()

            if not result.success or result.session_path is None:
                self._jobs.fail_job(job_id, result.error or "TSF extraction failed.")
                return

            self._jobs.set_stage(job_id, 0.95, "Building file directory index…")

            try:
                if progress is not None:
                    progress("tsf_indexing", 0.95)
                index = build_file_index(result.session_id, result.session_path, archive_storage=result.archive_storage)
                if not parallel_search:
                    index.parallel_search = False
                start_content_indexing(result.session_id)
            except Exception as exc:
                drop_index(result.session_id)
                if result.archive_storage is not None:
                    result.archive_storage.close()
                cleanup_session(result.session_id, sessions_root=sessions_root)
                self._jobs.fail_job(job_id, str(exc) or "Failed to index TSF archive.")
                return

            self._sessions.mark_active(result.session_id, result.total_bytes)
            self._jobs.complete_job(
                job_id,
                session_id=result.session_id,
                total_files=result.total_files,
                skipped_count=len(result.skipped),
                catalogued=result.archive_storage is not None,
            )
        finally:
            release_slot()

    def start_upload(
        self,
        *,
        filename: str,
        stream: Any,
        max_zip_mb: int,
        ttl_hours: float,
        mounted_path: Path | None = None,
        desktop_source: tuple[Path, tuple[int, int, int, int]] | None = None,
        progress=None,
        extract_budget: int | None = None,
        catalog_only: bool | None = None,
        parallel_search: bool | None = None,
    ) -> dict[str, Any]:
        from fwmigrate.tsf.extractor import cleanup_old_sessions

        raw_name = Path(filename or "").name
        suffix = tsf_suffix(raw_name) if raw_name else None
        if suffix is None:
            raise ValidationError("Upload must be a .zip, .tgz, or .tar.gz TSF archive.")

        max_zip_bytes = int(max_zip_mb) * 1024 * 1024
        if desktop_source is not None:
            path, identity = desktop_source
            if not self._threaded or stream is not None or mounted_path is not None or raw_name != path.name:
                raise ValidationError("Invalid desktop TSF source.")
            if not 0 < identity[2] <= max_zip_bytes:
                raise SourceLimitError(f"Select a non-empty TSF archive up to {max_zip_mb} MB.")

        acquired = False
        if self._semaphore is not None:
            acquired = self._semaphore.acquire(blocking=False)
            if not acquired:
                raise TsfBusyError("TSF processing is busy; retry later.")

        def _release_slot() -> None:
            if acquired and self._semaphore is not None:
                self._semaphore.release()

        sessions_root = self._sessions.sessions_root()
        try:
            cleanup_old_sessions(max_age_hours=ttl_hours, sessions_root=sessions_root)
            self._sessions.prune_missing_sessions()
            sessions_root.mkdir(parents=True, exist_ok=True)
        except BaseException:
            _release_slot()
            raise

        job_id = uuid.uuid4().hex
        tmp_zip = sessions_root / f"_upload_{job_id}{suffix}"
        upload_lock = None
        if mounted_path is None and desktop_source is None:
            upload_lock = try_acquire_owner_lock(sessions_root / f"{tmp_zip.name}.owner.lock")

        def _cleanup_staging() -> None:
            nonlocal upload_lock
            if mounted_path is None and desktop_source is None:
                try:
                    tmp_zip.unlink(missing_ok=True)
                except OSError as exc:
                    _LOGGER.warning("Failed to remove TSF upload staging file %s: %s", tmp_zip.name, exc)
            if upload_lock is not None:
                upload_lock.release(remove_file=not tmp_zip.exists())
                upload_lock = None
        if mounted_path is not None:
            # Only a caller-authorized, read-only worker mount may take this path.
            if self._threaded:
                _release_slot()
                raise ValidationError("Mounted TSF archives require inline execution.")
            tmp_zip = mounted_path
            try:
                size = tmp_zip.stat().st_size
                if not tmp_zip.is_file() or size <= 0:
                    raise ValidationError("The uploaded archive is empty.")
                if size > max_zip_bytes:
                    raise SourceLimitError(f"TSF archive exceeds the {max_zip_mb} MB upload limit.")
            except BaseException:
                _release_slot()
                raise
        elif desktop_source is None:
            total_written = 0
            try:
                with tmp_zip.open("wb") as out_fh:
                    while True:
                        chunk = stream.read(1024 * 1024)
                        if not chunk:
                            break
                        total_written += len(chunk)
                        if total_written > max_zip_bytes:
                            raise SourceLimitError(f"TSF archive exceeds the {max_zip_mb} MB upload limit.")
                        out_fh.write(chunk)
            except SourceLimitError:
                _cleanup_staging()
                _release_slot()
                raise
            except OSError as exc:
                _cleanup_staging()
                _release_slot()
                raise RuntimeError("Failed to stage uploaded TSF archive.") from exc

            if total_written == 0:
                _cleanup_staging()
                _release_slot()
                raise ValidationError("The uploaded archive is empty.")

        extraction_limits = dict(self._extraction_limits)
        if extract_budget is not None:
            extraction_limits["max_extract_bytes"] = extract_budget
        if catalog_only is not None:
            extraction_limits["catalog_only"] = bool(catalog_only) and suffix == ".zip"
        elif mounted_path is not None:
            extraction_limits["catalog_only"] = suffix == ".zip"
        self._jobs.create_job(job_id, raw_name)

        source = desktop_source if desktop_source is not None else tmp_zip
        use_parallel_search = self._parallel_search if parallel_search is None else bool(parallel_search)

        def _worker() -> None:
            self._process_archive(
                job_id=job_id,
                source=source,
                desktop_mode=desktop_source is not None,
                max_zip_mb=max_zip_mb,
                sessions_root=sessions_root,
                extraction_limits=extraction_limits,
                cleanup_staging=_cleanup_staging,
                release_slot=_release_slot,
                progress=progress,
                parallel_search=use_parallel_search,
            )

        if not self._threaded:
            _worker()
            return {"success": True, "job_id": job_id, "filename": raw_name}

        try:
            thread = threading.Thread(
                target=_worker,
                daemon=True,
                name=f"tsf-extract-{job_id[:8]}",
            )
            thread.start()
        except Exception:
            try:
                _cleanup_staging()
                self._jobs.fail_job(job_id, "Could not start TSF processing.")
            finally:
                _release_slot()
            raise

        return {"success": True, "job_id": job_id, "filename": raw_name}
