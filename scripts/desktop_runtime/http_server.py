"""Local loopback Uvicorn ASGI server adapter for the desktop launcher."""

from __future__ import annotations

import os
import socket
import threading
from typing import Any


class _UvicornServerAdapter:
    """Expose the lifecycle and port interface used by the desktop launcher."""

    def __init__(self, asgi_app: Any, sock: socket.socket) -> None:
        import uvicorn

        self._sock = sock
        config = uvicorn.Config(
            asgi_app,
            log_level="warning",
            server_header=False,
            date_header=False,
            proxy_headers=False,
            forwarded_allow_ips="",
            timeout_keep_alive=5,
            lifespan="on",
        )
        self._server = uvicorn.Server(config)
        self._server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        self._close_lock = threading.Lock()
        self._closed = False

    @property
    def server_port(self) -> int:
        return int(self._sock.getsockname()[1])

    def serve_forever(self) -> None:
        try:
            self._server.run(sockets=[self._sock])
        finally:
            self._close()
            try:
                self._sock.close()
            except OSError:
                pass

    def _close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        self._server.should_exit = True

    def shutdown(self) -> None:
        self._close()

    def server_close(self) -> None:
        self._close()


def _max_request_body_size() -> int:
    """Match create_asgi_app's local MAX_CONTENT_LENGTH without importing FastAPI at boot."""
    from fwmigrate.collection.source_limits import DEFAULT_CONFIG_MIB, MIB, local_request_body_limit

    raw_upload_mb = os.environ.get("FWMIGRATE_MAX_UPLOAD_MB", str(DEFAULT_CONFIG_MIB))
    try:
        upload_mb = int(raw_upload_mb)
    except (TypeError, ValueError) as exc:
        raise ValueError("FWMIGRATE_MAX_UPLOAD_MB must be an integer") from exc
    if upload_mb < 0:
        raise ValueError("FWMIGRATE_MAX_UPLOAD_MB must not be negative")

    return local_request_body_limit(upload_mb * MIB)


def _bind_local_server(asgi_app: Any, port: int) -> _UvicornServerAdapter:
    """Bind the loopback Uvicorn ASGI server on 127.0.0.1."""
    backend = os.environ.get("FWMIGRATE_DESKTOP_HTTP_SERVER", "uvicorn").strip().lower() or "uvicorn"
    if backend != "uvicorn":
        raise ValueError("FWMIGRATE_DESKTOP_HTTP_SERVER must be 'uvicorn'")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("127.0.0.1", port))
        sock.listen(64)
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return _UvicornServerAdapter(asgi_app, sock)
