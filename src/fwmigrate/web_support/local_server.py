"""Local loopback WSGI server with dual-stack binding and HTTP/1.1 keep-alive."""

from __future__ import annotations

import threading
import time
import urllib.request
import webbrowser
from typing import Any

from werkzeug.serving import BaseWSGIServer, WSGIRequestHandler, make_server


class KeepAliveWSGIRequestHandler(WSGIRequestHandler):
    """Serve local requests over HTTP/1.1 so browsers can reuse TCP connections."""

    protocol_version = "HTTP/1.1"


def _companion_loopback_host(host: str) -> str | None:
    if host in {"127.0.0.1", "localhost"}:
        return "::1"
    if host == "::1":
        return "127.0.0.1"
    return None


class LocalServer:
    """Manage a primary Werkzeug server and an optional loopback companion."""

    def __init__(
        self,
        primary: BaseWSGIServer,
        companion: BaseWSGIServer | None = None,
        *,
        on_shutdown: Any = None,
    ) -> None:
        self._primary = primary
        self._companion = companion
        self._on_shutdown = on_shutdown
        self._lock = threading.Lock()
        self._closed = False

    @property
    def server_port(self) -> int:
        return self._primary.server_port

    def serve_forever(self) -> None:
        companion_thread: threading.Thread | None = None
        if self._companion is not None:
            companion_thread = threading.Thread(
                target=self._companion.serve_forever,
                daemon=True,
            )
            companion_thread.start()
        try:
            self._primary.serve_forever()
        finally:
            self.shutdown()
            if companion_thread is not None:
                companion_thread.join(timeout=2.0)

    def shutdown(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        if callable(self._on_shutdown):
            try:
                self._on_shutdown()
            except Exception:
                pass
        for srv in (self._primary, self._companion):
            if srv is None:
                continue
            try:
                srv.shutdown()
            except Exception:
                pass
            try:
                srv.server_close()
            except Exception:
                pass


def _start_maintenance_timer(app: Any, stop: threading.Event, interval_seconds: float = 300.0) -> threading.Thread:
    """Periodically reclaim expired/orphaned temporary resources while Local Web stays open."""

    def _run() -> None:
        from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import cleanup_stale_upload_dirs
        from fwmigrate.web_support.update_service import cleanup_update_staging

        ttl_hours = float(app.config.get("TSF_SESSION_TTL_HOURS", 6)) if hasattr(app, "config") else 6.0
        # Initial bounded recovery on startup without blocking bind.
        try:
            tsf_manager = app.extensions.get("tsf_session_manager") if hasattr(app, "extensions") else None
            if tsf_manager is not None:
                tsf_manager.recover_orphans(max_age_hours=0.0)
            cleanup_stale_upload_dirs(max_age_seconds=0)
            cleanup_update_staging()
        except Exception:
            pass
        while not stop.wait(interval_seconds):
            try:
                tsf_manager = app.extensions.get("tsf_session_manager") if hasattr(app, "extensions") else None
                if tsf_manager is not None:
                    tsf_manager.recover_orphans(max_age_hours=ttl_hours)
                backup_workspace = app.extensions.get("fmc_backup_workspace") if hasattr(app, "extensions") else None
                if backup_workspace is not None:
                    backup_workspace.expire_if_needed()
                cleanup_stale_upload_dirs()
            except Exception:
                pass

    thread = threading.Thread(target=_run, name="fwmigrate-temp-maintenance", daemon=True)
    thread.start()
    return thread


def create_local_server(
    app: Any,
    host: str = "127.0.0.1",
    port: int = 5000,
) -> LocalServer:
    """Bind a threaded HTTP/1.1 server on host plus its loopback family companion."""
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Development server must bind to loopback.")
    primary = make_server(
        host,
        port,
        app,
        threaded=True,
        request_handler=KeepAliveWSGIRequestHandler,
    )
    companion: BaseWSGIServer | None = None
    companion_host = _companion_loopback_host(host)
    if companion_host is not None:
        try:
            companion = make_server(
                companion_host,
                primary.server_port,
                app,
                threaded=True,
                request_handler=KeepAliveWSGIRequestHandler,
            )
        except OSError:
            companion = None

    def _cleanup_on_shutdown() -> None:
        try:
            from fwmigrate.web import clear_app_temporary_state

            clear_app_temporary_state(app)
        except Exception:
            pass

    return LocalServer(primary, companion, on_shutdown=_cleanup_on_shutdown)


def run_local_server(app: Any, host: str = "127.0.0.1", port: int = 5000) -> None:
    """Create and run the local HTTP/1.1 server until interrupted."""
    stop = threading.Event()
    server = create_local_server(app, host=host, port=port)
    _start_maintenance_timer(app, stop)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.shutdown()


def open_when_ready(url: str, stop: threading.Event, *, browser_url: str | None = None) -> None:
    """Open the actual bound URL only after a successful app readiness request."""
    deadline = time.monotonic() + 30
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    while not stop.is_set() and time.monotonic() < deadline:
        try:
            with opener.open(url + "api/capabilities", timeout=1) as response:
                if response.status == 200 and not stop.is_set():
                    webbrowser.open(browser_url or url)
                    return
        except OSError:
            pass
        stop.wait(0.2)
