"""Bounded TSF archive upload validation, staging, extraction, and indexing."""

from __future__ import annotations

from pathlib import Path
import threading
from typing import Any
import uuid

from fwmigrate.application.errors import SourceLimitError, ValidationError
from fwmigrate.application.tsf.jobs import TsfJobTracker
from fwmigrate.application.tsf.sessions import TsfSessionManager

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
    ) -> None:
        self._sessions = sessions
        self._jobs = jobs
        if max_concurrent_jobs is not None and max_concurrent_jobs < 1:
            raise ValueError("max_concurrent_jobs must be positive")
        self._semaphore = (
            threading.BoundedSemaphore(max_concurrent_jobs)
            if max_concurrent_jobs is not None
            else None
        )

    def start_upload(
        self,
        *,
        filename: str,
        stream: Any,
        max_zip_mb: int,
        ttl_hours: float,
    ) -> dict[str, Any]:
        from fwmigrate.tsf.extractor import cleanup_old_sessions

        raw_name = Path(filename or "").name
        suffix = tsf_suffix(raw_name) if raw_name else None
        if suffix is None:
            raise ValidationError("Upload must be a .zip, .tgz, or .tar.gz TSF archive.")

        acquired = False
        if self._semaphore is not None:
            acquired = self._semaphore.acquire(blocking=False)
            if not acquired:
                raise TsfBusyError("TSF processing is busy; retry later.")

        def _release_slot() -> None:
            if acquired and self._semaphore is not None:
                self._semaphore.release()

        max_zip_bytes = int(max_zip_mb) * 1024 * 1024
        sessions_root = self._sessions.sessions_root()
        cleanup_old_sessions(max_age_hours=ttl_hours, sessions_root=sessions_root)
        sessions_root.mkdir(parents=True, exist_ok=True)

        job_id = uuid.uuid4().hex
        tmp_zip = sessions_root / f"_upload_{job_id}{suffix}"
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
            tmp_zip.unlink(missing_ok=True)
            _release_slot()
            raise
        except OSError as exc:
            tmp_zip.unlink(missing_ok=True)
            _release_slot()
            raise RuntimeError("Failed to stage uploaded TSF archive.") from exc

        if total_written == 0:
            tmp_zip.unlink(missing_ok=True)
            _release_slot()
            raise ValidationError("The uploaded archive is empty.")

        self._jobs.create_job(job_id, raw_name)

        def _worker() -> None:
            from fwmigrate.tsf.extractor import cleanup_session, validate_and_extract
            from fwmigrate.tsf.indexer import build_file_index, drop_index, start_content_indexing

            try:
                try:
                    result = validate_and_extract(
                        tmp_zip,
                        progress_cb=lambda frac, msg: self._jobs.update_progress(job_id, frac, msg),
                        max_zip_mb=max_zip_mb,
                        sessions_root=sessions_root,
                    )
                except Exception as exc:
                    self._jobs.fail_job(job_id, str(exc) or "TSF extraction failed.")
                    return
                finally:
                    try:
                        tmp_zip.unlink(missing_ok=True)
                    except OSError:
                        pass

                if not result.success or result.session_path is None:
                    self._jobs.fail_job(job_id, result.error or "TSF extraction failed.")
                    return

                self._jobs.set_stage(job_id, 0.95, "Building file directory index…")

                try:
                    build_file_index(result.session_id, result.session_path)
                    start_content_indexing(result.session_id)
                except Exception as exc:
                    drop_index(result.session_id)
                    cleanup_session(result.session_id, sessions_root=sessions_root)
                    self._jobs.fail_job(job_id, str(exc) or "Failed to index TSF archive.")
                    return

                self._sessions.mark_active(result.session_id)
                self._jobs.complete_job(
                    job_id,
                    session_id=result.session_id,
                    total_files=result.total_files,
                    skipped_count=len(result.skipped),
                )
            finally:
                _release_slot()

        try:
            thread = threading.Thread(
                target=_worker,
                daemon=True,
                name=f"tsf-extract-{job_id[:8]}",
            )
            thread.start()
        except Exception:
            tmp_zip.unlink(missing_ok=True)
            _release_slot()
            raise

        return {"success": True, "job_id": job_id, "filename": raw_name}
