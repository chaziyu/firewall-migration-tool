"""Bounded thread-safe tracker for background TSF extraction jobs."""

from __future__ import annotations

import threading
from typing import Any

from fwmigrate.application.errors import NotFoundError, ValidationError

MAX_TRACKED_JOBS = 64


class TsfJobTracker:
    """Tracks TSF background extraction progress and enforces bounded job retention."""

    def __init__(self, *, lock: threading.Lock | None = None, max_tracked_jobs: int = MAX_TRACKED_JOBS) -> None:
        self.lock = lock or threading.Lock()
        self._max_tracked_jobs = max(1, int(max_tracked_jobs))
        self.jobs: dict[str, dict[str, Any]] = {}
        self._owners: dict[str, str] = {}

    def _prune_locked(self) -> None:
        if len(self.jobs) <= self._max_tracked_jobs:
            return
        finished = [jid for jid, info in self.jobs.items() if info.get("status") != "running"]
        for jid in finished[: max(0, len(self.jobs) - self._max_tracked_jobs)]:
            self.jobs.pop(jid, None)
            self._owners.pop(jid, None)

    def set_owner(self, job_id: str, owner: str | None) -> None:
        if not owner:
            return
        with self.lock:
            self._owners[job_id] = owner

    def get_owner(self, job_id: str) -> str | None:
        with self.lock:
            return self._owners.get(job_id)

    def clear(self) -> None:
        with self.lock:
            self.jobs.clear()
            self._owners.clear()

    def create_job(self, job_id: str, filename: str) -> None:
        with self.lock:
            self._prune_locked()
            self.jobs[job_id] = {
                "status": "running",
                "progress": 0.0,
                "message": "Queued for extraction…",
                "filename": filename,
                "session_id": "",
                "total_files": 0,
                "skipped_count": 0,
                "error": "",
            }

    def update_progress(self, job_id: str, frac: float, msg: str) -> None:
        with self.lock:
            job = self.jobs.get(job_id)
            if job is not None:
                job["progress"] = max(0.0, min(0.92, frac * 0.92))
                job["message"] = msg

    def set_stage(self, job_id: str, progress: float, message: str) -> None:
        with self.lock:
            job = self.jobs.get(job_id)
            if job is not None:
                job["progress"] = progress
                job["message"] = message

    def complete_job(self, job_id: str, *, session_id: str, total_files: int, skipped_count: int, catalogued: bool = False) -> None:
        with self.lock:
            job = self.jobs.get(job_id)
            if job is not None:
                job["status"] = "done"
                job["progress"] = 1.0
                job["message"] = f"Indexed {total_files:,} files." if catalogued else f"Extracted {total_files:,} files."
                job["session_id"] = session_id
                job["total_files"] = total_files
                job["skipped_count"] = skipped_count

    def fail_job(self, job_id: str, error: str) -> None:
        with self.lock:
            job = self.jobs.get(job_id)
            if job is not None:
                job["status"] = "error"
                job["progress"] = 1.0
                job["error"] = error

    def get_job(self, job_id: str) -> dict[str, Any]:
        from fwmigrate.tsf.extractor import is_valid_session_id

        if not is_valid_session_id(job_id):
            raise ValidationError("Invalid TSF job ID.")
        with self.lock:
            job = self.jobs.get(job_id)
            snapshot = dict(job) if job is not None else None
        if snapshot is None:
            raise NotFoundError("TSF job not found.")
        return {"success": True, **snapshot}
