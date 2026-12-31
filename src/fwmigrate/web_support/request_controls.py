"""Application-owned, process-local controls for API processing."""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict
from functools import wraps
from urllib.parse import urlsplit

try:
    from flask import current_app, g, jsonify, make_response, request
    from werkzeug.wsgi import ClosingIterator, get_host
except ImportError:  # pragma: no cover - Static Web runs FastAPI without Flask/Werkzeug
    current_app = g = jsonify = make_response = request = None  # type: ignore[assignment]
    ClosingIterator = get_host = None  # type: ignore[assignment]

from fwmigrate.infrastructure.artifact_storage import (
    ArtifactStorageBudget,
    DEFAULT_ARTIFACT_SPOOL_THRESHOLD_BYTES,
    DEFAULT_MAX_EXPORT_ARTIFACT_BYTES,
    DEFAULT_MAX_EXPORT_ARTIFACT_STORAGE_BYTES,
)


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


def trusted_local_request() -> bool:
    """Return True only for exact loopback peer and loopback Host requests."""
    return is_trusted_local_peer(request.remote_addr, request.host_url)


def live_device_access_allowed(app):
    return is_live_access_allowed(app.config, remote_addr=request.remote_addr, host_url=request.host_url)


def exposure_probe_access_allowed(app):
    """Require both the exposure-probe capability and a trusted local request."""
    return (
        bool(app.config.get('EXPOSURE_PROBE_ENABLED', app.config['WEB_MODE'] == 'local'))
        and not app.config.get('BROWSER_RUNTIME', False)
        and trusted_local_request()
    )


def offline_backup_access_allowed(app):
    """Offline archive parsing is independent of device/network access."""
    return is_offline_backup_allowed(app.config, remote_addr=request.remote_addr, host_url=request.host_url)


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
        """Keep a streaming response in the drain count after Flask teardown."""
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
    """Transport-neutral host/origin/loopback check shared by Flask and ASGI routes."""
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


def register_request_controls(app):
    limiter = IPRateLimiter(limit=app.config['API_RATE_LIMIT_PER_MINUTE'])
    maximum = app.config['MAX_CONCURRENT_REQUESTS']
    if maximum < 1:
        raise ValueError('Request control limits must be positive')
    semaphore = threading.BoundedSemaphore(maximum)
    shutdown_gate = ApiShutdownGate()
    app.extensions['request_controls'] = {
        'rate_limiter': limiter,
        'semaphore': semaphore,
        'shutdown_gate': shutdown_gate,
    }
    app.config.setdefault('MAX_EXPORT_ARTIFACT_BYTES', DEFAULT_MAX_EXPORT_ARTIFACT_BYTES)
    app.config.setdefault('MAX_EXPORT_ARTIFACT_STORAGE_BYTES', DEFAULT_MAX_EXPORT_ARTIFACT_STORAGE_BYTES)
    app.config.setdefault('EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES', DEFAULT_ARTIFACT_SPOOL_THRESHOLD_BYTES)
    app.extensions['artifact_storage_budget'] = ArtifactStorageBudget(
        max_artifact_bytes=int(app.config['MAX_EXPORT_ARTIFACT_BYTES']),
        max_total_bytes=int(app.config['MAX_EXPORT_ARTIFACT_STORAGE_BYTES']),
    )
    spool_threshold = int(app.config['EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES'])
    if not 1 <= spool_threshold <= int(app.config['MAX_EXPORT_ARTIFACT_BYTES']):
        raise ValueError('EXPORT_ARTIFACT_SPOOL_THRESHOLD_BYTES must fit the configured artifact size limit')
    export_maximum = app.config['MAX_CONCURRENT_EXPORTS']
    if export_maximum < 1:
        raise ValueError('Export concurrency must be positive')
    app.extensions['request_controls']['exports'] = threading.BoundedSemaphore(export_maximum)

    @app.before_request
    def protect_browser_requests():
        denied = check_request_security(
            remote_addr=request.remote_addr,
            hostname=urlsplit('//' + get_host(request.environ)).hostname,
            path=request.path,
            method=request.method,
            host_url=request.host_url,
            origin=request.headers.get('Origin'),
            sec_fetch_site=request.headers.get('Sec-Fetch-Site'),
            browser_runtime=bool(app.config.get('BROWSER_RUNTIME', False)),
            web_mode=app.config['WEB_MODE'],
            allowed_hosts=app.config['ALLOWED_HOSTS'],
            allow_dev_origins=bool(app.config.get('ALLOW_DEV_ORIGINS')),
        )
        if denied is not None:
            status, body = denied
            return jsonify(body), status
        return None

    def rejected(code, message, retry_after):
        response = jsonify({'success': False, 'error': message, 'error_code': code})
        response.status_code = 429
        response.headers['Retry-After'] = str(retry_after)
        return response

    @app.before_request
    def admit_api_request():
        if not request.path.startswith('/api/') or request.method == 'OPTIONS':
            return None
        if request.path in {'/api/update/prepare-shutdown', '/api/update/cancel-shutdown'}:
            return None
        if not shutdown_gate.enter():
            response = jsonify({
                'success': False,
                'error': 'The application is preparing to update; retry after it restarts.',
                'error_code': 'server_shutting_down',
            })
            response.status_code = 503
            response.headers['Retry-After'] = '30'
            return response
        g.api_shutdown_permit = True
        return None

    @app.teardown_request
    def release_api_shutdown_permit(_error):
        if g.pop('api_shutdown_permit', False):
            shutdown_gate.leave()

    @app.before_request
    def control_api_processing():
        if request.method != 'POST' or not request.path.startswith('/api/'):
            return None
        retry_after = limiter.retry_after(request.remote_addr or '')
        if retry_after:
            return rejected('rate_limit_exceeded', 'API request rate limit exceeded', retry_after)
        if not semaphore.acquire(blocking=False):
            return rejected('server_busy', 'Server is busy; retry later', 1)
        g.api_processing_permit = semaphore
        return None

    @app.teardown_request
    def release_api_processing(_error):
        permit = g.pop('api_processing_permit', None)
        if permit is not None:
            permit.release()


def limit_export_response(view):
    """Bound workbook generation AND retained response buffers until WSGI close."""
    @wraps(view)
    def limited(*args, **kwargs):
        semaphore = current_app.extensions['request_controls']['exports']
        if not semaphore.acquire(blocking=False):
            response = jsonify({'success': False, 'error': 'Workbook export is busy; retry later',
                                'error_code': 'export_busy'})
            response.status_code = 429
            response.headers['Retry-After'] = '1'
            return response
        released = False
        gate_retained = False
        shutdown_gate = current_app.extensions['request_controls']['shutdown_gate']
        lock = threading.Lock()

        def release():
            nonlocal released
            with lock:
                if not released:
                    released = True
                    semaphore.release()
                    if gate_retained:
                        shutdown_gate.leave()

        try:
            response = make_response(view(*args, **kwargs))
            if response.status_code >= 400:
                release()
            else:
                shutdown_gate.retain_active_request()
                gate_retained = True
                # send_file uses direct_passthrough, bypassing Response.call_on_close.
                original = response.response

                def finish():
                    try:
                        close = getattr(original, 'close', None)
                        if close is not None:
                            close()
                    finally:
                        release()

                def stream():
                    try:
                        yield from original
                    finally:
                        finish()

                # Also handle close before the generator is first advanced.
                response.response = ClosingIterator(stream(), finish)
            return response
        except BaseException:
            release()
            raise
    return limited
