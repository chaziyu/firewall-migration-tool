"""Headless local HTTP server entry point for the native desktop launcher."""

from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Any

try:
    from startup_trace import record_startup_event
except ImportError:
    from scripts.startup_trace import record_startup_event

try:
    from desktop_runtime import (
        _DesktopOpenFileStore,
        _DesktopTransferStore,
        _LazyFlaskWSGI,
        _WaitressServerAdapter,
        _bind_local_server,
        _configure_environment,
        _resolve_frontend_dist,
        _wait_for_frontend_index,
        _waitress_max_request_body_size,
        start_flask_boot_thread,
    )
except ImportError:
    from scripts.desktop_runtime import (
        _DesktopOpenFileStore,
        _DesktopTransferStore,
        _LazyFlaskWSGI,
        _WaitressServerAdapter,
        _bind_local_server,
        _configure_environment,
        _resolve_frontend_dist,
        _wait_for_frontend_index,
        _waitress_max_request_body_size,
        start_flask_boot_thread,
    )

__all__ = [
    "_WaitressServerAdapter",
    "_bind_local_server",
    "_wait_for_frontend_index",
    "_waitress_max_request_body_size",
    "main",
]


class _DesktopActivity:
    """Keep the backend busy through response streaming and detached TSF extraction."""

    def __init__(self, app: Any) -> None:
        self.app = app
        self.lock = threading.Lock()
        self.resumed = threading.Event()
        self.active = 0
        self.idle = False
        self.last_work = time.monotonic()

    def poll(self) -> None:
        with self.lock:
            if self.active or self.idle:
                return
            if any(t.name.startswith("tsf-extract-") for t in threading.enumerate()):
                self.last_work = time.monotonic()
            elif time.monotonic() - self.last_work >= 30:
                self.idle = True
                print("DESKTOP IDLE", flush=True)

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Any:
        if environ.get("PATH_INFO") == "/api/capabilities" and environ.get("REQUEST_METHOD") == "GET":
            return self.app(environ, start_response)
        return self._stream(environ, start_response)

    def _stream(self, environ: dict[str, Any], start_response: Any) -> Any:
        with self.lock:
            if self.idle:
                self.resumed.clear()
                print("DESKTOP BUSY", flush=True)
                # Bound the wait if the launcher is shutting down or unresponsive.
                self.resumed.wait(timeout=2)
                self.idle = False
            self.active += 1
        try:
            response = self.app(environ, start_response)
            try:
                for chunk in response:
                    yield chunk
            finally:
                if hasattr(response, "close"):
                    response.close()
        finally:
            with self.lock:
                self.active -= 1
                self.last_work = time.monotonic()


def main(argv: list[str] | None = None) -> int:
    """Bind the loopback HTTP server immediately and initialize Flask in parallel."""
    record_startup_event("python_entry")
    parser = argparse.ArgumentParser(description="Run headless Firewall Migration Tool desktop backend.")
    parser.add_argument("--port", type=int, default=0, help="TCP port to bind on 127.0.0.1 (0 = auto).")
    parser.add_argument("--browser-mode", action="store_true", help="Allow an external browser to use the loopback server.")
    parser.add_argument(
        "--ready-stdout",
        action="store_true",
        help="Emit 'READY <url>' on stdout as soon as the loopback server is listening.",
    )
    args = parser.parse_args(argv)
    if args.port < 0 or args.port > 65535:
        parser.error("--port must be between 0 and 65535")

    _configure_environment()
    dist_dir = Path(os.environ.get("FWMIGRATE_FRONTEND_DIST_DIR") or _resolve_frontend_dist())
    desktop_token = os.environ.pop("FWMIGRATE_DESKTOP_TOKEN", None)
    if not args.browser_mode and (
        not desktop_token or len(desktop_token) != 64 or any(c not in "0123456789abcdef" for c in desktop_token)
    ):
        parser.error("The desktop server must be started by the native launcher.")

    flask_ready = threading.Event()
    flask_state: dict[str, Any] = {}
    open_file_store = _DesktopOpenFileStore()
    transfer_store = _DesktopTransferStore()
    wsgi_app = _LazyFlaskWSGI(
        dist_dir,
        flask_ready,
        flask_state,
        open_file_store=open_file_store,
        transfer_store=transfer_store,
        desktop_token=desktop_token,
        require_desktop_token=not args.browser_mode,
    )

    activity = None
    if os.environ.pop("FWMIGRATE_DESKTOP_ACTIVITY", None) == "1" and args.ready_stdout and not args.browser_mode:
        activity = _DesktopActivity(wsgi_app)
    server = _bind_local_server(activity or wsgi_app, args.port)
    record_startup_event("http_bound")
    stop_event = threading.Event()

    def _request_stop(*_args: Any) -> None:
        stop_event.set()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _request_stop)
            except (ValueError, OSError):
                pass

    server_thread = threading.Thread(target=server.serve_forever, name="fwmigrate-http", daemon=True)
    server_thread.start()
    start_flask_boot_thread(flask_ready, flask_state, record_event=record_startup_event)

    def _startup_recovery() -> None:
        if not flask_ready.wait(timeout=30.0) or stop_event.is_set():
            return
        app = flask_state.get("app")
        if app is None:
            return
        try:
            from fwmigrate.web import recover_app_orphans

            recover_app_orphans(app)
        except Exception:
            pass

    threading.Thread(target=_startup_recovery, name="fwmigrate-startup-recovery", daemon=True).start()

    url = f"http://127.0.0.1:{server.server_port}/"
    if args.ready_stdout and not args.browser_mode:
        index_path = dist_dir / "index.html"
        if not _wait_for_frontend_index(index_path, stop_event):
            print(f"Desktop frontend was not ready: {index_path}", file=sys.stderr, flush=True)
            stop_event.set()
        else:
            record_startup_event("frontend_index_available")
    if args.ready_stdout and (args.browser_mode or not stop_event.is_set()):
        print(f"READY {url}", flush=True)

    stdin = sys.stdin
    if stdin is not None:
        try:
            is_tty = stdin.isatty()
        except Exception:
            is_tty = True
        if not is_tty:
            def _watch_stdin() -> None:
                try:
                    while True:
                        chunk = stdin.read(1)
                        if chunk == "R" and activity:
                            activity.resumed.set()
                        if chunk == "":
                            break
                except Exception:
                    pass
                finally:
                    stop_event.set()

            threading.Thread(target=_watch_stdin, name="fwmigrate-stdin-watch", daemon=True).start()

    try:
        while not stop_event.wait(timeout=0.5):
            if activity and flask_ready.is_set():
                activity.poll()
            if not server_thread.is_alive():
                break
    except KeyboardInterrupt:
        stop_event.set()
    finally:
        try:
            app = flask_state.get("app")
            if app is not None:
                from fwmigrate.web import clear_app_temporary_state

                clear_app_temporary_state(app)
        except Exception:
            pass
        try:
            from fwmigrate.web_support.chat_service import chat_store

            chat_store.clear_all()
        except Exception:
            pass
        try:
            server.shutdown()
        except Exception:
            pass
        try:
            server.server_close()
        except Exception:
            pass
        if server_thread.is_alive():
            server_thread.join(timeout=6.0)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
