"""Flask initialization and frontend readiness helpers for the desktop server."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Callable


def _wait_for_frontend_index(index_path: Path, stop_event: threading.Event, timeout: float = 30.0) -> bool:
    """Wait until index_path exists and is readable, or stop_event/timeout fires."""
    deadline = time.monotonic() + timeout
    while not stop_event.is_set() and time.monotonic() < deadline:
        try:
            with index_path.open("rb") as index_file:
                if index_file.read(1):
                    return True
        except OSError:
            stop_event.wait(0.1)
    return False


def start_flask_boot_thread(
    flask_ready: threading.Event,
    flask_state: dict[str, Any],
    *,
    record_event: Callable[[str], None] | None = None,
) -> threading.Thread:
    """Start background initialization of the Flask application."""

    def _boot_flask() -> None:
        if record_event is not None:
            record_event("flask_factory_started")
        try:
            from fwmigrate.web_asgi import create_asgi_app

            flask_state["app"] = create_asgi_app()
            if record_event is not None:
                record_event("flask_factory_complete")
        except BaseException as exc:  # pragma: no cover - surfaced on request
            flask_state["error"] = exc
            if record_event is not None:
                record_event("flask_factory_failed")
        finally:
            flask_ready.set()

    thread = threading.Thread(target=_boot_flask, name="fwmigrate-flask-boot", daemon=True)
    thread.start()
    return thread
