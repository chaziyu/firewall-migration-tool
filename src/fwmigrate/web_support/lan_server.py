"""Waitress-backed LAN server runtime and graceful lifecycle helpers."""

from __future__ import annotations

import errno
import ipaddress
import os
import signal
import threading
import time
import urllib.request
import webbrowser
from collections.abc import Callable
from typing import Any

import click


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})


def is_loopback_host(host: str) -> bool:
    """Return True when host is a local loopback bind target."""
    return (host or "").strip().lower() in LOOPBACK_HOSTS


def validate_lan_host(host: str) -> None:
    """Unauthenticated lab hosting must bind a specific private IPv4 address."""
    try:
        address = ipaddress.IPv4Address(host)
    except ValueError as exc:
        raise click.ClickException("LAN lab mode requires a private IPv4 bind address.") from exc
    if (not address.is_private or address.is_loopback or address.is_unspecified
            or address.is_link_local or address.is_multicast or address.is_reserved):
        raise click.ClickException("LAN lab mode requires a specific private IPv4 address (not wildcard or public).")


def resolve_waitress_max_request_body_size(app: Any) -> int:
    """Align Waitress request-body limit with the Flask app's upload/TSF limits."""
    max_content = int(app.config.get("MAX_CONTENT_LENGTH") or 0)
    tsf_max_mb = int(app.config.get("TSF_MAX_ZIP_MB", 100))
    tsf_bytes = tsf_max_mb * 1024 * 1024 + 5_000_000
    return max(max_content, tsf_bytes)


def _env_int(name: str) -> int | None:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return None
    return int(raw.strip())


def build_lan_app_config(
    *,
    host: str,
    lan_mode: bool,
    dns_hostname: str | None = None,
) -> dict[str, Any]:
    """Build Flask config overrides for public/LAN hosting without mutating local defaults."""
    config: dict[str, Any] = {"WEB_MODE": "public"}
    if not lan_mode:
        return config

    validate_lan_host(host)
    # Explicit lab mode only: retain public-mode restrictions, but no login.
    config["LAN_LAB_MODE"] = True
    config["TRUSTED_PROXY_FOR"] = 0
    config["TRUSTED_PROXY_PROTO"] = 0
    config["REQUIRE_WEB_AUTH"] = False

    # Conservative Phase 5 LAN resource defaults unless explicitly overridden by environment.
    config["MAX_CONCURRENT_REQUESTS"] = _env_int("FWMIGRATE_MAX_CONCURRENT_REQUESTS") or 2
    config["MAX_CONCURRENT_EXPORTS"] = _env_int("FWMIGRATE_MAX_CONCURRENT_EXPORTS") or 1
    config["ANALYSIS_CACHE_MAX_ENTRIES"] = _env_int("FWMIGRATE_ANALYSIS_CACHE_MAX_ENTRIES") or 4
    config["ANALYSIS_CACHE_MAX_BYTES"] = (
        _env_int("FWMIGRATE_ANALYSIS_CACHE_MAX_BYTES") or 256 * 1024 * 1024
    )
    config["ANALYSIS_CACHE_TTL_SECONDS"] = _env_int("FWMIGRATE_ANALYSIS_CACHE_TTL_SECONDS") or 1800
    config["MAX_CONCURRENT_TSF_JOBS"] = _env_int("FWMIGRATE_MAX_CONCURRENT_TSF_JOBS") or 1

    # Keep the lab allowlist explicit, independent of inherited public settings.
    allowed = [host.lower()]
    if dns_hostname:
        cleaned_dns = dns_hostname.strip().lower()
        if cleaned_dns and cleaned_dns not in allowed:
            allowed.append(cleaned_dns)
    if allowed:
        config["ALLOWED_HOSTS"] = allowed

    return config


def format_lan_banner(
    *,
    host: str,
    port: int,
    interface_name: str | None = None,
    dns_hostname: str | None = None,
) -> str:
    """Format the LAN Hosting Mode startup banner."""
    display_iface = (interface_name or "").strip() or host
    display_hostname = (dns_hostname or "").strip()
    lines = [
        "LAN Hosting Mode",
        "====================================",
        "Server : Waitress",
        "Status : Running",
        f"Interface : {display_iface}",
        f"Port : {port}",
        "IP URL:",
        f"http://{host}:{port}",
    ]
    if display_hostname:
        lines.extend([
            "Hostname URL (if resolvable):",
            f"http://{display_hostname}:{port}",
        ])
    lines.extend([
        "Authentication : Disabled (isolated lab only)",
        "WARNING: No transport encryption. Use synthetic configurations only.",
        "Live Collection : Disabled",
        "Internet Access : Not configured",
        "Press Ctrl+C to stop.",
    ])
    return "\n".join(lines)


def cleanup_app_resources(app: Any) -> None:
    """Release temporary TSF sessions and in-memory caches on server shutdown."""
    extensions = getattr(app, "extensions", None)
    if not isinstance(extensions, dict):
        return
    coordinator = extensions.get("source_session_coordinator")
    if coordinator is not None and hasattr(coordinator, "clear_all"):
        try:
            coordinator.clear_all()
        except Exception:
            pass
    tsf_cleanup = extensions.get("tsf_cleanup_all")
    if callable(tsf_cleanup):
        try:
            tsf_cleanup()
        except Exception:
            pass


def _format_bind_error(host: str, port: int, exc: OSError) -> str:
    if exc.errno in {errno.EADDRINUSE, 10048}:
        return (
            f"Port {port} on {host} is already in use. "
            "Close the conflicting process or choose a different --port."
        )
    if exc.errno in {errno.EADDRNOTAVAIL, 10049}:
        return (
            f"Interface address {host} is not available on this machine. "
            "Verify the selected network adapter is connected."
        )
    return f"Failed to bind {host}:{port}: {exc}"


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


def run_waitress_server(
    app: Any,
    *,
    host: str,
    port: int,
    threads: int = 4,
    on_bound: Callable[[int], None] | None = None,
    open_browser: bool = False,
) -> None:
    """Run the Flask WSGI app with Waitress, handling port conflicts and clean shutdown."""
    if not 1 <= threads <= 32:
        raise click.ClickException("Waitress threads must be between 1 and 32.")
    try:
        from waitress import create_server
    except ImportError as exc:
        raise click.ClickException(
            "Waitress is required for LAN hosting. Install it with: pip install waitress==3.0.2"
        ) from exc

    try:
        server = create_server(
            app,
            host=host,
            port=port,
            threads=threads,
            connection_limit=64,
            channel_timeout=60,
            max_request_body_size=resolve_waitress_max_request_body_size(app),
            trusted_proxy=None,
            expose_tracebacks=False,
            channel_request_lookahead=0,
        )
    except OSError as exc:
        raise click.ClickException(_format_bind_error(host, port, exc)) from exc

    def _shutdown_signal(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    previous_sigterm = None
    if hasattr(signal, "SIGTERM"):
        try:
            previous_sigterm = signal.signal(signal.SIGTERM, _shutdown_signal)
        except ValueError:
            previous_sigterm = None

    stop_browser = threading.Event()
    try:
        if on_bound is not None or open_browser:
            # Waitress exposes the real port after binding, including port=0.
            bound_port = int(server.effective_port)
            if on_bound is not None:
                on_bound(bound_port)
            if open_browser:
                url = f"http://{host}:{bound_port}/"
                token = app.config.get("LAN_CTC_HOST_TOKEN") if app.config.get("LAN_CTC_TEST_MODE") is True else None
                kwargs = {"browser_url": url + "#fw-lan-ctc-host=" + token} if token else {}
                threading.Thread(
                    target=open_when_ready,
                    args=(url, stop_browser),
                    daemon=True,
                    **({"kwargs": kwargs} if kwargs else {}),
                ).start()
        server.run()
    except KeyboardInterrupt:
        pass
    finally:
        stop_browser.set()
        if previous_sigterm is not None and hasattr(signal, "SIGTERM"):
            try:
                signal.signal(signal.SIGTERM, previous_sigterm)
            except ValueError:
                pass
        try:
            server.close()
        except Exception:
            pass
        dispatcher = getattr(server, "task_dispatcher", None)
        if dispatcher is not None and hasattr(dispatcher, "shutdown"):
            try:
                dispatcher.shutdown(timeout=5)
            except Exception:
                pass
        cleanup_app_resources(app)
