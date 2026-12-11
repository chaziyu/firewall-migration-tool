from threading import Event
import time

import pytest

from fwmigrate.runtime.tasks import TaskManager, TaskQueueFullError


def _wait_for_state(manager, task_id, expected):
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline:
        status = manager.status(task_id)
        if status and status["status"] == expected:
            return status
        time.sleep(0.01)
    raise AssertionError(f"Task did not reach {expected}.")


def test_task_manager_bounds_pending_work_and_reports_completion():
    started = Event()
    release = Event()
    manager = TaskManager(max_workers=1, max_pending=1)
    try:
        task_id = manager.submit(lambda: (started.set(), release.wait(2), {"done": True})[-1])
        assert started.wait(1)
        with pytest.raises(TaskQueueFullError):
            manager.submit(lambda: None)
        release.set()

        assert _wait_for_state(manager, task_id, "COMPLETED") == {
            "task_id": task_id, "status": "COMPLETED", "result": {"done": True},
        }
    finally:
        release.set()
        manager.close()


def test_task_manager_cancels_queued_work_and_sanitizes_failures():
    started = Event()
    release = Event()
    manager = TaskManager(max_workers=1, max_pending=2)
    try:
        running = manager.submit(lambda: (started.set(), release.wait(2), "finished")[-1])
        assert started.wait(1)
        queued = manager.submit(lambda: pytest.fail("cancelled task must not run"))
        assert manager.cancel(queued) is True
        assert manager.status(queued) == {"task_id": queued, "status": "CANCELLED"}
        assert manager.cancel(running) is False
        release.set()
    finally:
        release.set()
        manager.close()

    failed = TaskManager()
    try:
        task_id = failed.submit(lambda: (_ for _ in ()).throw(RuntimeError("private source text")))
        status = _wait_for_state(failed, task_id, "FAILED")
        assert status == {"task_id": task_id, "status": "FAILED",
                          "error": {"code": "task_failed", "message": "Desktop task failed."}}
        assert "private source text" not in repr(status)
    finally:
        failed.close()


def test_task_manager_reports_timeout_without_claiming_running_work_was_stopped():
    started = Event()
    release = Event()
    manager = TaskManager(max_workers=1, max_pending=1, timeout_seconds=0.02)
    try:
        task_id = manager.submit(lambda: (started.set(), release.wait(2), "finished")[-1])
        assert started.wait(1)
        time.sleep(0.03)

        assert manager.status(task_id) == {
            "task_id": task_id, "status": "TIMED_OUT",
            "error": {"code": "task_timeout", "message": "Desktop task exceeded its time limit."},
        }
        assert manager.cancel(task_id) is False
        with pytest.raises(TaskQueueFullError):
            manager.submit(lambda: None)
        release.set()
    finally:
        release.set()
        manager.close()


def test_task_manager_async_completion_cancellation_and_late_results_settle_once():
    started = Event()
    release = Event()
    settled = []
    manager = TaskManager(max_workers=1, max_pending=1)
    try:
        manager.submit_async("client-task", lambda: (started.set(), release.wait(2), {"done": True})[-1],
                             lambda **result: settled.append(result))
        assert started.wait(1)
        assert manager.cancel_async("client-task") is True
        assert settled == [{"error": {"code": "task_cancelled", "message": "Desktop task was cancelled."}}]
        with pytest.raises(ValueError):
            manager.submit_async("client-task", lambda: "wrong task", lambda **result: settled.append(result))
        with pytest.raises(TaskQueueFullError):
            manager.submit_async("next", lambda: None, lambda **result: None)
        release.set()
        deadline = time.monotonic() + 1
        while time.monotonic() < deadline:
            try:
                manager.submit_async("next", lambda: "ok", lambda **result: settled.append(result))
                break
            except TaskQueueFullError:
                time.sleep(0.01)
        else:
            raise AssertionError("Async task slot was not released after late completion.")
        deadline = time.monotonic() + 1
        while len(settled) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert settled[1:] == [{"result": "ok"}]
        assert len(settled) == 2
    finally:
        release.set()
        manager.close()


def test_task_manager_async_timeout_discards_late_result():
    started = Event()
    release = Event()
    settled = []
    manager = TaskManager(max_workers=1, max_pending=1, timeout_seconds=0.02)
    try:
        manager.submit_async("slow-task", lambda: (started.set(), release.wait(2), "late")[-1],
                             lambda **result: settled.append(result))
        assert started.wait(1)
        deadline = time.monotonic() + 1
        while not settled and time.monotonic() < deadline:
            time.sleep(0.01)
        assert settled == [{"error": {"code": "task_timeout", "message": "Desktop task exceeded its time limit."}}]
        release.set()
        time.sleep(0.03)
        assert len(settled) == 1
    finally:
        release.set()
        manager.close()


def test_task_manager_stale_cancel_cannot_settle_reused_client_id():
    started = Event()
    release = Event()
    cancel_entered = Event()
    allow_cancel = Event()
    settled = []
    manager = TaskManager(max_workers=1, max_pending=1)
    original_finish = manager._finish_async

    def delayed_finish(task_id, **kwargs):
        if kwargs.get("error", {}).get("code") == "task_cancelled":
            cancel_entered.set()
            allow_cancel.wait(1)
        return original_finish(task_id, **kwargs)

    manager._finish_async = delayed_finish
    try:
        manager.submit_async("reused-id", lambda: (started.set(), release.wait(2), "old")[-1],
                             lambda **result: settled.append(result))
        assert started.wait(1)
        cancel_result = []
        cancel_thread = __import__("threading").Thread(
            target=lambda: cancel_result.append(manager.cancel_async("reused-id")),
        )
        cancel_thread.start()
        assert cancel_entered.wait(1)
        release.set()
        deadline = time.monotonic() + 1
        while not settled and time.monotonic() < deadline:
            time.sleep(0.01)
        assert settled == [{"result": "old"}]

        manager.submit_async("reused-id", lambda: "new", lambda **result: settled.append(result))
        allow_cancel.set()
        cancel_thread.join(1)
        deadline = time.monotonic() + 1
        while len(settled) < 2 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert cancel_result == [False]
        assert settled == [{"result": "old"}, {"result": "new"}]
    finally:
        allow_cancel.set()
        release.set()
        manager.close()


def test_task_manager_clear_completed_drops_retained_results_but_keeps_running_tasks():
    started = Event()
    release = Event()
    manager = TaskManager(max_workers=2, max_pending=2)
    try:
        running = manager.submit(lambda: (started.set(), release.wait(2), "done")[-1])
        assert started.wait(1)
        completed = manager.submit(lambda: "result")
        assert _wait_for_state(manager, completed, "COMPLETED")["result"] == "result"
        manager.clear_completed()
        assert manager.status(completed) is None
        assert manager.status(running)["status"] == "RUNNING"
    finally:
        release.set()
        manager.close()
