"""Local loopback Uvicorn ASGI server with dual-stack binding and HTTP/1.1 keep-alive."""

from __future__ import annotations

import socket
import threading
import time
import urllib.request
import webbrowser
from typing import Any

from fwmigrate.storage.lifecycle import SESSION_SWEEP_INTERVAL_SECONDS


def _companion_loopback_host(host: str) -> str | None:
    if host in {"127.0.0.1", "localhost"}:
        return "::1"
    if host == "::1":
        return "127.0.0.1"
    return None


def _bind_tcp_socket(host: str, port: int) -> socket.socket:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6 and hasattr(socket, "IPPROTO_IPV6"):
        try:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except OSError:
            pass
    try:
        sock.bind((host, port))
        sock.listen(128)
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


def _make_uvicorn_server(app: Any, *, timeout_keep_alive: int = 5):
    import uvicorn

    config = uvicorn.Config(
        app,
        log_level="warning",
        server_header=False,
        date_header=False,
        proxy_headers=False,
        forwarded_allow_ips="",
        timeout_keep_alive=timeout_keep_alive,
        lifespan="on",
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    return server


class LocalServer:
    """Manage a primary Uvicorn server and an optional loopback companion."""

    def __init__(
        self,
        app: Any,
        primary_socket: socket.socket,
        companion_socket: socket.socket | None = None,
        *,
        on_shutdown: Any = None,
    ) -> None:
        self._app = app
        self._primary_socket = primary_socket
        self._companion_socket = companion_socket
        self._primary_server = _make_uvicorn_server(app)
        self._companion_server = _make_uvicorn_server(app) if companion_socket is not None else None
        self._on_shutdown = on_shutdown
        self._lock = threading.Lock()
        self._closed = False

    @property
    def server_port(self) -> int:
        return int(self._primary_socket.getsockname()[1])

    def serve_forever(self) -> None:
        companion_thread: threading.Thread | None = None
        if self._companion_server is not None and self._companion_socket is not None:
            companion_thread = threading.Thread(
                target=self._companion_server.run,
                kwargs={"sockets": [self._companion_socket]},
                name="fwmigrate-http-companion",
                daemon=True,
            )
            companion_thread.start()
        try:
            self._primary_server.run(sockets=[self._primary_socket])
        finally:
            self.shutdown()
            if companion_thread is not None:
                companion_thread.join(timeout=2.0)
            for sock in (self._primary_socket, self._companion_socket):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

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
        for srv in (self._primary_server, self._companion_server):
            if srv is not None:
                srv.should_exit = True

    def server_close(self) -> None:
        self.shutdown()


def _start_maintenance_timer(
    app: Any,
    stop: threading.Event,
    interval_seconds: float = SESSION_SWEEP_INTERVAL_SECONDS,
) -> threading.Thread:
    """Periodically reclaim expired/orphaned temporary resources while Local Web stays open."""

    def _run() -> None:
        from fwmigrate.web_asgi import recover_app_orphans, sweep_expired_workspaces

        host = getattr(getattr(app, "state", None), "host_app", app)
        try:
            recover_app_orphans(host)
        except Exception:
            pass
        while not stop.wait(interval_seconds):
            try:
                sweep_expired_workspaces(host)
                recover_app_orphans(host)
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
    """Bind a loopback Uvicorn HTTP/1.1 server on host plus its loopback family companion."""
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Development server must bind to loopback.")
    bind_host = "127.0.0.1" if host == "localhost" else host
    primary_socket = _bind_tcp_socket(bind_host, port)
    companion_socket: socket.socket | None = None
    companion_host = _companion_loopback_host(host)
    if companion_host is not None:
        try:
            companion_socket = _bind_tcp_socket(companion_host, primary_socket.getsockname()[1])
        except OSError:
            companion_socket = None

    def _cleanup_on_shutdown() -> None:
        try:
            from fwmigrate.web_asgi import clear_temporary_state

            host_obj = getattr(getattr(app, "state", None), "host_app", app)
            clear_temporary_state(host_obj)
        except Exception:
            pass

    return LocalServer(app, primary_socket, companion_socket, on_shutdown=_cleanup_on_shutdown)


def run_local_server(app: Any, host: str = "127.0.0.1", port: int = 5000) -> None:
    """Create and run the local HTTP/1.1 Uvicorn server until interrupted."""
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
