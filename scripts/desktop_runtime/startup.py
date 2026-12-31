"""FastAPI initialization and frontend readiness helpers for the desktop server."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .environment import _resolve_frontend_dist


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


def start_app_boot_thread(
    app_ready: threading.Event,
    app_state: dict[str, Any],
    *,
    config: dict[str, Any] | None = None,
    record_event: Callable[[str], None] | None = None,
) -> threading.Thread:
    """Start background initialization of the FastAPI application."""

    def _boot_app() -> None:
        if record_event is not None:
            record_event("app_factory_started")
        try:
            from fwmigrate.web_asgi import create_asgi_app

            resolved_config: dict[str, Any] = {
                "WEB_MODE": os.environ.get("FWMIGRATE_WEB_MODE", "local"),
                "FRONTEND_DIST_DIR": str(os.environ.get("FWMIGRATE_FRONTEND_DIST_DIR") or _resolve_frontend_dist()),
                "DESKTOP_FILE_TRANSFER_ENABLED": True,
                "UPDATE_ENABLED": True,
            }
            if config:
                resolved_config.update(config)
            app_state["app"] = create_asgi_app(config=resolved_config)
            if record_event is not None:
                record_event("app_factory_complete")
        except BaseException as exc:  # pragma: no cover - surfaced on request
            app_state["error"] = exc
            if record_event is not None:
                record_event("app_factory_failed")
        finally:
            app_ready.set()

    thread = threading.Thread(target=_boot_app, name="fwmigrate-app-boot", daemon=True)
    thread.start()
    return thread


# Keep alias for existing callers/tests during transition.
start_flask_boot_thread = start_app_boot_thread
