from __future__ import annotations

import threading
from pathlib import Path
import pytest
from scripts.desktop_runtime.environment import _resolve_frontend_dist
from scripts.desktop_runtime.startup import _wait_for_frontend_index
from scripts.desktop_runtime.startup import start_flask_boot_thread



def test_native_readiness_waits_for_readable_index_and_cancels(tmp_path: Path) -> None:
    index = tmp_path / "index.html"
    stop = threading.Event()
    threading.Timer(0.05, lambda: index.write_text("<html/>", encoding="utf-8")).start()
    assert _wait_for_frontend_index(index, stop, timeout=1.0)
    assert not _wait_for_frontend_index(tmp_path / "missing.html", stop, timeout=0.05)

    stop.set()
    assert not _wait_for_frontend_index(tmp_path / "later.html", stop, timeout=1.0)


def test_resolve_frontend_dist_prefers_env_override(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    custom_dist = tmp_path / "custom_frontend"
    custom_dist.mkdir()
    monkeypatch.setenv("FWMIGRATE_FRONTEND_DIST_DIR", str(custom_dist))
    assert _resolve_frontend_dist() == custom_dist


@pytest.mark.parametrize("fail", [False, True])
def test_flask_boot_signals_readiness_or_failure(monkeypatch, fail):
    import fwmigrate.web

    app = object()
    events = []

    def create_app():
        if fail:
            raise RuntimeError("synthetic startup failure")
        return app

    monkeypatch.setattr(fwmigrate.web, "create_app", create_app)
    ready, state = threading.Event(), {}
    worker = start_flask_boot_thread(ready, state, record_event=events.append)
    worker.join(timeout=5)
    assert not worker.is_alive()
    assert ready.is_set()
    assert events == ["flask_factory_started", "flask_factory_failed" if fail else "flask_factory_complete"]
    if fail:
        assert isinstance(state["error"], RuntimeError)
        assert "app" not in state
    else:
        assert state["app"] is app
