"""Local loopback HTTP server adapters (Waitress default and stdlib wsgiref fallback)."""

from __future__ import annotations

import os
import threading
from typing import Any


def _create_wsgiref_server(wsgi_app: Any, address: tuple[str, int]) -> Any:
    """Load the stdlib rollback server only when that backend is selected."""
    import socketserver
    from wsgiref.simple_server import WSGIRequestHandler, WSGIServer

    class _ThreadedWSGIServer(socketserver.ThreadingMixIn, WSGIServer):
        """Threaded stdlib WSGI server for local fallback mode."""

        daemon_threads = True
        allow_reuse_address = True

    class _QuietWSGIRequestHandler(WSGIRequestHandler):
        """Suppress per-request stderr logging during desktop app operation."""

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

    server = _ThreadedWSGIServer(address, _QuietWSGIRequestHandler)
    server.set_app(wsgi_app)
    return server


class _WaitressServerAdapter:
    """Expose the lifecycle and port interface used by the desktop launcher."""

    def __init__(self, server: Any) -> None:
        self._server = server
        self._close_lock = threading.Lock()
        self._closed = False

    @property
    def server_port(self) -> int:
        return int(self._server.effective_port)

    def serve_forever(self) -> None:
        try:
            self._server.run()
        finally:
            self._server.task_dispatcher.shutdown(timeout=5)

    def _close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self._server.close()

    def shutdown(self) -> None:
        self._close()

    def server_close(self) -> None:
        self._close()


def _waitress_max_request_body_size() -> int:
    """Match create_app's local MAX_CONTENT_LENGTH without importing Flask at boot."""
    raw_upload_mb = os.environ.get("FWMIGRATE_MAX_UPLOAD_MB", "500")
    try:
        upload_mb = int(raw_upload_mb)
    except (TypeError, ValueError) as exc:
        raise ValueError("FWMIGRATE_MAX_UPLOAD_MB must be an integer") from exc
    if upload_mb < 0:
        raise ValueError("FWMIGRATE_MAX_UPLOAD_MB must not be negative")

    from fwmigrate.collection.source_limits import SNAPSHOT_MAX_BYTES

    max_source_bytes = upload_mb * 1024 * 1024
    return max(max_source_bytes, 2 * SNAPSHOT_MAX_BYTES) + 5_000_000


def _bind_local_server(wsgi_app: Any, port: int) -> Any:
    """Bind the configured loopback WSGI server on 127.0.0.1."""
    backend = os.environ.get("FWMIGRATE_DESKTOP_HTTP_SERVER", "waitress").strip().lower() or "waitress"
    if backend == "wsgiref":
        return _create_wsgiref_server(wsgi_app, ("127.0.0.1", port))
    if backend != "waitress":
        raise ValueError("FWMIGRATE_DESKTOP_HTTP_SERVER must be 'wsgiref' or 'waitress'")

    try:
        from waitress import create_server
    except ImportError as exc:
        raise RuntimeError("Waitress is required when FWMIGRATE_DESKTOP_HTTP_SERVER=waitress") from exc

    raw_threads = os.environ.get("FWMIGRATE_DESKTOP_HTTP_THREADS", "4")
    try:
        threads = int(raw_threads)
    except (TypeError, ValueError) as exc:
        raise ValueError("FWMIGRATE_DESKTOP_HTTP_THREADS must be an integer from 1 to 32") from exc
    if not 1 <= threads <= 32:
        raise ValueError("FWMIGRATE_DESKTOP_HTTP_THREADS must be an integer from 1 to 32")

    from fwmigrate.collection.source_limits import FMC_ARCHIVE_BYTES

    server = create_server(
        wsgi_app,
        host="127.0.0.1",
        port=port,
        threads=threads,
        connection_limit=64,
        channel_timeout=60,
        max_request_body_size=max(_waitress_max_request_body_size(), FMC_ARCHIVE_BYTES),
        trusted_proxy=None,
        expose_tracebacks=False,
        channel_request_lookahead=0,
    )
    return _WaitressServerAdapter(server)
