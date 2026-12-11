"""Bounded background task execution for desktop IPC requests."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass
import secrets
import threading
import time
from typing import Any, Callable


class TaskQueueFullError(RuntimeError):
    """Raised when all running and queued IPC task slots are occupied."""


class TaskFailure(RuntimeError):
    """A task error safe to return to the frontend with a stable error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.public_message = message


@dataclass
class _Task:
    future: Future
    submitted_at: float
    expires_at: float
    timed_out: bool = False


@dataclass
class _AsyncTask:
    future: Future
    on_settle: Callable[..., None]
    timer: threading.Timer | None = None


class TaskManager:
    def __init__(self, *, max_workers: int = 2, max_pending: int = 4,
                 timeout_seconds: float = 900, ttl_seconds: float = 1800,
                 clock: Callable[[], float] = time.monotonic) -> None:
        if max_workers < 1 or max_pending < max_workers or timeout_seconds <= 0 or ttl_seconds <= 0:
            raise ValueError("TaskManager limits must be positive and max_pending must cover every worker.")
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="fwmigrate-ipc")
        self._slots = threading.BoundedSemaphore(max_pending)
        self._timeout_seconds = timeout_seconds
        self._ttl_seconds = ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        self._tasks: dict[str, _Task] = {}
        self._async_tasks: dict[str, _AsyncTask] = {}
        self._async_ids: set[str] = set()
        self._closed = False

    def submit(self, operation: Callable[[], Any]) -> str:
        if not callable(operation):
            raise TypeError("Task operation must be callable.")
        with self._lock:
            if self._closed:
                raise RuntimeError("TaskManager is closed.")
            self._prune_locked(self._clock())
            if not self._slots.acquire(blocking=False):
                raise TaskQueueFullError("Desktop task queue is full.")
            task_id = secrets.token_urlsafe(24)
            submitted_at = self._clock()
            try:
                future = self._executor.submit(operation)
            except BaseException:
                self._slots.release()
                raise
            self._tasks[task_id] = _Task(future, submitted_at, submitted_at + self._ttl_seconds)
            future.add_done_callback(lambda _future: self._slots.release())
            return task_id

    def submit_async(self, task_id: str, operation: Callable[[], Any], on_settle: Callable[..., None]) -> None:
        if not isinstance(task_id, str) or not task_id or len(task_id) > 128 or not callable(operation) or not callable(on_settle):
            raise ValueError("Async desktop task request is invalid.")
        with self._lock:
            if self._closed:
                raise RuntimeError("TaskManager is closed.")
            self._prune_locked(self._clock())
            if task_id in self._tasks or task_id in self._async_ids:
                raise ValueError("Async desktop task id is already in use.")
            if not self._slots.acquire(blocking=False):
                raise TaskQueueFullError("Desktop task queue is full.")
            try:
                future = self._executor.submit(operation)
            except BaseException:
                self._slots.release()
                raise
            self._async_ids.add(task_id)
            task = _AsyncTask(future, on_settle)
            task.timer = threading.Timer(self._timeout_seconds, self._timeout_async, args=(task_id, task))
            task.timer.daemon = True
            self._async_tasks[task_id] = task
            future.add_done_callback(lambda completed: self._async_done(task_id, completed))
            task.timer.start()

    def cancel_async(self, task_id: str) -> bool:
        with self._lock:
            task = self._async_tasks.get(task_id)
        if task is None:
            return False
        if not self._finish_async(
            task_id, expected=task,
            error={"code": "task_cancelled", "message": "Desktop task was cancelled."},
        ):
            return False
        task.future.cancel()
        return True

    def status(self, task_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._prune_locked(self._clock())
            task = self._tasks.get(task_id)
        if task is None:
            return None
        future = task.future
        if not future.done() and self._clock() - task.submitted_at >= self._timeout_seconds:
            task.timed_out = True
            future.cancel()
        if task.timed_out:
            return {"task_id": task_id, "status": "TIMED_OUT",
                    "error": {"code": "task_timeout", "message": "Desktop task exceeded its time limit."}}
        if future.cancelled():
            state = "CANCELLED"
        elif not future.done():
            state = "RUNNING" if future.running() else "PENDING"
        else:
            try:
                result = future.result()
            except TaskFailure as exc:
                return {"task_id": task_id, "status": "FAILED",
                        "error": {"code": exc.code, "message": exc.public_message}}
            except Exception:
                return {"task_id": task_id, "status": "FAILED", "error": {"code": "task_failed", "message": "Desktop task failed."}}
            return {"task_id": task_id, "status": "COMPLETED", "result": result}
        return {"task_id": task_id, "status": state}

    def cancel(self, task_id: str) -> bool:
        with self._lock:
            task = self._tasks.get(task_id)
        return bool(task and task.future.cancel())

    def clear_completed(self) -> None:
        with self._lock:
            completed = [task_id for task_id, task in self._tasks.items() if task.future.done()]
            for task_id in completed:
                del self._tasks[task_id]

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            futures = [task.future for task in self._tasks.values()]
            async_tasks = list(self._async_tasks.items())
            futures.extend(task.future for _, task in async_tasks)
        for task_id, task in async_tasks:
            self._finish_async(task_id, expected=task, error={
                "code": "task_cancelled", "message": "Desktop task was cancelled.",
            })
        for future in futures:
            future.cancel()
        self._executor.shutdown(wait=True, cancel_futures=True)

    def _timeout_async(self, task_id: str, expected: _AsyncTask) -> None:
        with self._lock:
            task = self._async_tasks.get(task_id)
        if task is not expected:
            return
        if not self._finish_async(task_id, expected=expected, error={
            "code": "task_timeout", "message": "Desktop task exceeded its time limit.",
        }):
            return
        task.future.cancel()

    def _async_done(self, task_id: str, completed: Future) -> None:
        with self._lock:
            self._async_ids.discard(task_id)
            task = self._async_tasks.get(task_id)
            if task is not None and task.future is completed:
                del self._async_tasks[task_id]
        self._slots.release()
        if task is not None and task.future is completed:
            self._settle_async(task, completed=completed)

    def _finish_async(self, task_id: str, *, expected: _AsyncTask | None = None,
                      completed: Future | None = None, error: dict | None = None) -> bool:
        with self._lock:
            task = self._async_tasks.get(task_id)
            if task is None or (expected is not None and task is not expected):
                return False
            del self._async_tasks[task_id]
        self._settle_async(task, error=error, completed=completed)
        return True

    @staticmethod
    def _settle_async(task: _AsyncTask, *, completed: Future | None = None, error: dict | None = None) -> None:
        if task.timer is not None:
            task.timer.cancel()
        if error is None:
            try:
                result = completed.result()
                outcome = {"result": result}
            except TaskFailure as exc:
                outcome = {"error": {"code": exc.code, "message": exc.public_message}}
            except Exception:
                outcome = {"error": {"code": "task_failed", "message": "Desktop task failed."}}
        else:
            outcome = {"error": error}
        try:
            task.on_settle(**outcome)
        except Exception:
            pass

    def _prune_locked(self, now: float) -> None:
        expired = [task_id for task_id, task in self._tasks.items()
                   if task.expires_at <= now and task.future.done()]
        for task_id in expired:
            del self._tasks[task_id]
