"""Application-owned, process-local controls for API processing."""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from urllib.parse import urlsplit


def is_trusted_local_peer(remote_addr: str | None, host_url: str) -> bool:
    """Return True only for exact loopback peer and loopback Host values."""
    return (
        remote_addr in {'127.0.0.1', '::1'}
        and urlsplit(host_url).hostname in {'localhost', '127.0.0.1', '::1'}
    )


def is_live_access_allowed(config, *, remote_addr: str | None, host_url: str) -> bool:
    """Transport-neutral live-device access check."""
    return (
        bool(config.get('LIVE_DEVICE_ACCESS_ENABLED', config['WEB_MODE'] == 'local'))
        and not config.get('BROWSER_RUNTIME', False)
        and is_trusted_local_peer(remote_addr, host_url)
    )


def is_offline_backup_allowed(config, *, remote_addr: str | None, host_url: str) -> bool:
    """Transport-neutral offline archive access check."""
    return bool(config.get('BROWSER_RUNTIME')) or is_live_access_allowed(
        config, remote_addr=remote_addr, host_url=host_url
    )


class IPRateLimiter:
    """Fixed windows with bounded tracking; saturation fails closed for new IPs."""

    def __init__(self, limit=30, window=60, max_entries=4096, *, clock=time.monotonic):
        if limit < 1 or window <= 0 or max_entries < 1:
            raise ValueError('Request control limits must be positive')
        self.limit = limit
        self.window = window
        self.max_entries = max_entries
        self.clock = clock
        self.entries = OrderedDict()
        self.lock = threading.Lock()

    def retry_after(self, ip):
        """Consume a request, returning zero if allowed or seconds until retry."""
        with self.lock:
            now = self.clock()
            while self.entries:
                _, (started, _) = next(iter(self.entries.items()))
                if now - started < self.window:
                    break
                self.entries.popitem(last=False)
            entry = self.entries.get(ip)
            if entry is None:
                if len(self.entries) >= self.max_entries:
                    started, _ = next(iter(self.entries.values()))
                    return max(1, math.ceil(started + self.window - now))
                self.entries[ip] = (now, 1)
                return 0
            started, count = entry
            if count >= self.limit:
                return max(1, math.ceil(started + self.window - now))
            self.entries[ip] = (started, count + 1)
            return 0


class ApiShutdownGate:
    """Stop new API work and wait for active requests before an in-app update."""

    def __init__(self):
        self._condition = threading.Condition()
        self._closing = False
        self._active = 0

    def enter(self) -> bool:
        with self._condition:
            if self._closing:
                return False
            self._active += 1
            return True

    def leave(self) -> None:
        with self._condition:
            if self._active > 0:
                self._active -= 1
            self._condition.notify_all()

    def retain_active_request(self) -> None:
        """Keep a streaming response in the drain count."""
        with self._condition:
            self._active += 1

    def begin_shutdown(self, timeout: float) -> bool:
        deadline = time.monotonic() + max(0.0, timeout)
        with self._condition:
            if self._closing:
                return False
            self._closing = True
            while self._active:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._closing = False
                    self._condition.notify_all()
                    return False
                self._condition.wait(remaining)
            return True

    def resume(self) -> None:
        with self._condition:
            self._closing = False
            self._condition.notify_all()


def check_request_security(
    *,
    remote_addr: str | None,
    hostname: str | None,
    path: str,
    method: str,
    host_url: str,
    origin: str | None,
    sec_fetch_site: str | None,
    browser_runtime: bool,
    web_mode: str,
    allowed_hosts: list[str] | tuple[str, ...] | set[str],
    allow_dev_origins: bool,
) -> tuple[int, dict[str, object]] | None:
    """Transport-neutral host/origin/loopback check for ASGI routes."""
    if not browser_runtime and remote_addr not in {'127.0.0.1', '::1'}:
        return 403, {'success': False, 'error': 'Only loopback HTTP requests are supported'}
    if hostname not in allowed_hosts:
        return 400, {'success': False, 'error': 'Host is not allowed'}
    if not path.startswith('/api/') or method == 'OPTIONS':
        return None
    origins = {host_url.rstrip('/')}
    if web_mode == 'local' and allow_dev_origins:
        origins.update({'http://127.0.0.1:5173', 'http://localhost:5173'})
    if (origin is not None and origin not in origins) or (
        origin is None and sec_fetch_site == 'cross-site'
    ):
        return 403, {'success': False, 'error': 'Cross-origin API requests are not allowed'}
    return None


def try_admit_request(
    controls: dict[str, object],
    *,
    remote_addr: str | None,
    method: str,
    path: str,
) -> tuple[bool, bool, tuple[int, dict[str, object], dict[str, str]] | None]:
    """Acquire shared shutdown and processing permits; return rejection tuple if denied."""
    if not path.startswith('/api/') or method == 'OPTIONS':
        return False, False, None
    shutdown_acquired = False
    processing_acquired = False
    if path not in {'/api/update/prepare-shutdown', '/api/update/cancel-shutdown'}:
        shutdown_gate = controls['shutdown_gate']
        if not shutdown_gate.enter():
            return False, False, (
                503,
                {
                    'success': False,
                    'error': 'The application is preparing to update; retry after it restarts.',
                    'error_code': 'server_shutting_down',
                },
                {'Retry-After': '30'},
            )
        shutdown_acquired = True
    if method == 'POST':
        retry_after = controls['rate_limiter'].retry_after(remote_addr or '')
        if retry_after:
            if shutdown_acquired:
                controls['shutdown_gate'].leave()
            return False, False, (
                429,
                {
                    'success': False,
                    'error': 'API request rate limit exceeded',
                    'error_code': 'rate_limit_exceeded',
                },
                {'Retry-After': str(retry_after)},
            )
        semaphore = controls['semaphore']
        if not semaphore.acquire(blocking=False):
            if shutdown_acquired:
                controls['shutdown_gate'].leave()
            return False, False, (
                429,
                {
                    'success': False,
                    'error': 'Server is busy; retry later',
                    'error_code': 'server_busy',
                },
                {'Retry-After': '1'},
            )
        processing_acquired = True
    return shutdown_acquired, processing_acquired, None


def release_request_permits(
    controls: dict[str, object],
    shutdown_acquired: bool,
    processing_acquired: bool,
) -> None:
    """Release permits previously acquired via try_admit_request."""
    if processing_acquired:
        controls['semaphore'].release()
    if shutdown_acquired:
        controls['shutdown_gate'].leave()
