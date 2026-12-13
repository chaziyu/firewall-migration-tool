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
    from desktop_launcher import (
        _DesktopOpenFileStore,
        _DesktopTransferStore,
        _LazyFlaskWSGI,
        _QuietWSGIRequestHandler,
        _ThreadedWSGIServer,
        _configure_environment,
        _resolve_frontend_dist,
    )
except ImportError:
    from scripts.desktop_launcher import (
        _DesktopOpenFileStore,
        _DesktopTransferStore,
        _LazyFlaskWSGI,
        _QuietWSGIRequestHandler,
        _ThreadedWSGIServer,
        _configure_environment,
        _resolve_frontend_dist,
    )


def _bind_local_server(wsgi_app: Any, port: int) -> _ThreadedWSGIServer:
    server = _ThreadedWSGIServer(("127.0.0.1", port), _QuietWSGIRequestHandler)
    server.set_app(wsgi_app)
    return server


def _wait_for_frontend_index(index_path: Path, stop_event: threading.Event, timeout: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout
    while not stop_event.is_set() and time.monotonic() < deadline:
        try:
            with index_path.open("rb") as index_file:
                if index_file.read(1):
                    return True
        except OSError:
            stop_event.wait(0.1)
    return False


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

    def _boot_flask() -> None:
        record_startup_event("flask_factory_started")
        try:
            from fwmigrate.web import create_app

            flask_state["app"] = create_app()
            record_startup_event("flask_factory_complete")
        except BaseException as exc:  # pragma: no cover - surfaced on request
            flask_state["error"] = exc
            record_startup_event("flask_factory_failed")
        finally:
            flask_ready.set()

    server = _bind_local_server(wsgi_app, args.port)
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
    threading.Thread(target=_boot_flask, name="fwmigrate-flask-boot", daemon=True).start()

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
                        if chunk == "":
                            break
                except Exception:
                    pass
                finally:
                    stop_event.set()

            threading.Thread(target=_watch_stdin, name="fwmigrate-stdin-watch", daemon=True).start()

    try:
        while not stop_event.wait(timeout=0.5):
            if not server_thread.is_alive():
                break
    except KeyboardInterrupt:
        stop_event.set()
    finally:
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

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
