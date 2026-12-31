import os
import io
import secrets
import tempfile
from typing import Any
import logging

from flask import Flask, Request as FlaskRequest, current_app, jsonify, request
from flask.json.provider import DefaultJSONProvider
from werkzeug.exceptions import HTTPException

try:
    import orjson as _orjson
except ImportError:  # pragma: no cover - stdlib fallback when optional wheel is absent
    _orjson = None

from fwmigrate.application.source.session import SourceSessionCoordinator
from fwmigrate.infrastructure.cache import (
    AnalysisCache,
    SealedSourceStore,
    SourceSessionStore,
    cache_byte_limits_from_app,
    cache_concurrency_limit_from_app,
    cache_estimate_object_limit_from_app,
    cache_settings_from_app,
)
from fwmigrate.web_support.request_controls import live_device_access_allowed, register_request_controls
from fwmigrate.web_support.request_source import SourceCacheExpiredError
from fwmigrate.web_support.public_errors import safe_validation_message

from fwmigrate.collection.builtin import register_builtin_collectors
from fwmigrate.collection.snapshot import MAX_BYTES
from fwmigrate.conversion.builtin import register_builtin_conversion_pairs
from fwmigrate.conversion.registry import conversion_pairs
from fwmigrate.source_reporting import source_reporters as source_reporters
from fwmigrate.source_reporting.builtin import register_builtin_source_reporters
from fwmigrate.web_api.conversion import register_conversion_routes
from fwmigrate.web_api.source import register_source_routes
from fwmigrate.web_api.fmc_backup import register_fmc_backup_routes
from fwmigrate.web_api.checkpoint_backup import register_checkpoint_backup_routes
from fwmigrate.web_api.diagnostics import register_diagnostic_routes
from fwmigrate.web_api.portable_cli import register_portable_cli_routes
from fwmigrate.web_api.sanitizer import register_sanitizer_routes
from fwmigrate.web_api.simulators import register_simulator_routes
from fwmigrate.web_api.tsf import register_tsf_routes
from fwmigrate.web_api.reference import register_reference_routes
from fwmigrate.web_support.frontend import register_frontend_routes

register_builtin_collectors()
register_builtin_source_reporters()
register_builtin_conversion_pairs()

_LOGGER = logging.getLogger(__name__)




class _MemoryOnlyUploadRequest(FlaskRequest):
    """Keep bounded customer uploads in memory; spool TSF archives to disk."""

    max_form_memory_size = MAX_BYTES + 1_000_000

    @property
    def max_content_length(self):
        if self.path == '/api/fmc-backup/upload' and current_app.config.get('WEB_MODE') == 'local':
            from fwmigrate.collection.cisco_ftd.fmc.backup.archive import BackupLimits
            return BackupLimits().archive_bytes
        if self.path == '/api/tsf/upload':
            from fwmigrate.collection.source_limits import DEFAULT_TSF_MIB, MIB, REQUEST_OVERHEAD_BYTES
            tsf_max_mb = int(current_app.config.get('TSF_MAX_ZIP_MB', DEFAULT_TSF_MIB))
            return tsf_max_mb * MIB + REQUEST_OVERHEAD_BYTES
        return super().max_content_length

    def _get_file_stream(
        self,
        total_content_length,
        content_type,
        filename=None,
        content_length=None,
    ):
        if self.path == '/api/tsf/upload' or (total_content_length or 0) > MAX_BYTES:
            return tempfile.SpooledTemporaryFile(max_size=16 * 1024 * 1024)
        return io.BytesIO()


class _OrjsonJSONProvider(DefaultJSONProvider):
    """Fast UTF-8 JSON provider backed by orjson with DefaultJSONProvider fallback."""

    sort_keys = False

    def _orjson_option(self, *, sort_keys: bool, indent: Any) -> int:
        assert _orjson is not None
        option = _orjson.OPT_NON_STR_KEYS | _orjson.OPT_PASSTHROUGH_DATETIME
        if sort_keys:
            option |= _orjson.OPT_SORT_KEYS
        if indent == 2:
            option |= _orjson.OPT_INDENT_2
        return option

    def dumps(self, obj: Any, **kwargs: Any) -> str:
        if _orjson is None:
            return super().dumps(obj, **kwargs)
        unsupported = set(kwargs) - {"default", "sort_keys", "indent"}
        if unsupported or kwargs.get("indent") not in {None, 2}:
            return super().dumps(obj, **kwargs)
        default = kwargs.get("default", self.default)
        sort_keys = kwargs.get("sort_keys", self.sort_keys)
        option = self._orjson_option(sort_keys=sort_keys, indent=kwargs.get("indent"))
        try:
            return _orjson.dumps(obj, default=default, option=option).decode("utf-8")
        except (TypeError, ValueError):
            return super().dumps(obj, **kwargs)

    def loads(self, s: str | bytes, **kwargs: Any) -> Any:
        if _orjson is None or kwargs:
            return super().loads(s, **kwargs)
        return _orjson.loads(s)

    def response(self, *args: Any, **kwargs: Any):
        if _orjson is None:
            return super().response(*args, **kwargs)
        obj = self._prepare_response_obj(args, kwargs)
        indent = 2 if ((self.compact is None and self._app.debug) or self.compact is False) else None
        option = self._orjson_option(sort_keys=self.sort_keys, indent=indent)
        try:
            payload = _orjson.dumps(obj, default=self.default, option=option) + b"\n"
        except (TypeError, ValueError):
            return super().response(*args, **kwargs)
        return self._app.response_class(payload, mimetype=self.mimetype)


class _LocalFlask(Flask):
    """Route local loopback app.run() calls through the dual-stack HTTP/1.1 server."""

    json_provider_class = _OrjsonJSONProvider

    def run(self, host=None, port=None, debug=None, load_dotenv=True, **options):
        resolved_host = host or '127.0.0.1'
        resolved_port = int(port or 5000)
        if resolved_host not in {'127.0.0.1', '::1', 'localhost'}:
            raise ValueError('Development server must bind to loopback.')
        if not debug and not options and resolved_host in {'127.0.0.1', '::1', 'localhost'}:
            from fwmigrate.web_support.local_server import run_local_server

            run_local_server(self, host=resolved_host, port=resolved_port)
            return
        super().run(host=host, port=port, debug=debug, load_dotenv=load_dotenv, **options)


def clear_app_temporary_state(app) -> None:
    """Release all session-scoped in-memory and temporary filesystem resources for app."""
    if app is None:
        return
    coordinator = app.extensions.get('source_session_coordinator')
    if coordinator is not None:
        coordinator.clear_all()
    else:
        for key in ('analysis_cache', 'sealed_source_store', 'source_session_store'):
            store = app.extensions.get(key)
            if store is not None:
                store.clear()
    backup_workspace = app.extensions.get('fmc_backup_workspace')
    if backup_workspace is not None:
        backup_workspace.clear()
    conversion_engine = app.extensions.get('conversion_engine')
    if conversion_engine is not None:
        conversion_engine.clear_all()
    tsf_cleanup = app.extensions.get('tsf_cleanup_all')
    if callable(tsf_cleanup):
        tsf_cleanup()


def recover_app_orphans(app) -> None:
    """Best-effort bounded orphan recovery for managed temporary roots."""
    if app is None or bool(app.config.get('BROWSER_RUNTIME')):
        return
    try:
        from fwmigrate.application.source.cisco_ftd.fmc.backup.workspace import cleanup_stale_upload_dirs
        cleanup_stale_upload_dirs(max_age_seconds=0)
    except Exception:
        _LOGGER.warning('FMC orphan recovery failed')
    try:
        tsf_manager = app.extensions.get('tsf_session_manager')
        if tsf_manager is not None:
            tsf_manager.recover_orphans(max_age_hours=0.0)
    except Exception:
        _LOGGER.warning('TSF orphan recovery failed')
    try:
        from fwmigrate.web_support.update_service import cleanup_update_staging
        cleanup_update_staging()
    except Exception:
        _LOGGER.warning('Update staging orphan recovery failed')


def create_app(test_config=None):
    base_dir = os.path.dirname(os.path.abspath(__file__))
    frontend_dist = os.path.join(os.path.dirname(base_dir), 'frontend', 'dist')

    app = _LocalFlask(__name__, static_folder=None)
    app.request_class = _MemoryOnlyUploadRequest

    app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0

    if test_config:
        app.config.update(test_config)
    app.config['SECRET_KEY'] = (
        app.config.get('SECRET_KEY')
        or os.environ.get('FWMIGRATE_SESSION_SECRET')
        or secrets.token_hex(32)
    )
    app.config['SESSION_COOKIE_HTTPONLY'] = True
    app.config.setdefault('SESSION_COOKIE_SAMESITE', 'Lax')
    app.config.setdefault('FRONTEND_DIST_DIR', os.environ.get('FWMIGRATE_FRONTEND_DIST_DIR') or frontend_dist)
    app.config.setdefault('WEB_MODE', os.environ.get('FWMIGRATE_WEB_MODE', 'public'))
    if app.config['WEB_MODE'] not in {'public', 'local'}:
        raise ValueError('WEB_MODE must be public or local')
    # The restricted profile is shared by the in-process browser adapter and
    # bounded processing tests; it is not a supported HTTP hosting mode.
    for setting in ('TRUSTED_PROXY_FOR', 'TRUSTED_PROXY_PROTO'):
        value = app.config.get(setting, os.environ.get('FWMIGRATE_' + setting, '0'))
        if type(value) not in (int, str) or str(value) != '0':
            raise ValueError('Proxy trust is not supported')
    if not app.config.get('ALLOWED_HOSTS'):
        app.config['ALLOWED_HOSTS'] = ['localhost', '127.0.0.1', '::1']
    is_local_mode = app.config['WEB_MODE'] == 'local'
    from fwmigrate.analysis.maintenance import catalog_snapshot
    lifecycle_cache_dir = app.config.get('LIFECYCLE_CACHE_DIR')
    if is_local_mode and not lifecycle_cache_dir:
        from pathlib import Path
        root = os.environ.get('LOCALAPPDATA') or os.environ.get('XDG_DATA_HOME')
        lifecycle_cache_dir = (Path(root) / 'FirewallMigrationTool' / 'lifecycle'
                               if root else Path.home() / '.local' / 'share' / 'fwmigrate' / 'lifecycle')
    browser_runtime = bool(app.config.get('BROWSER_RUNTIME'))
    app.config.setdefault('STORAGE_MODE', 'memfs' if browser_runtime else 'filesystem')
    catalog_snapshot.configure(lifecycle_cache_dir if is_local_mode else None,
                               browser=browser_runtime,
                               online=app.config.get('LIFECYCLE_CATALOG_ONLINE', is_local_mode or browser_runtime))
    from fwmigrate.infrastructure.cache.cve_cache import configure_persistent_cve_cache
    cve_cache_dir = app.config.get('CVE_CACHE_DIR')
    if is_local_mode and not cve_cache_dir:
        from pathlib import Path
        root = os.environ.get('LOCALAPPDATA') or os.environ.get('XDG_DATA_HOME')
        cve_cache_dir = (Path(root) / 'FirewallMigrationTool' / 'cve_reference'
                         if root else Path.home() / '.local' / 'share' / 'fwmigrate' / 'cve_reference')
    configure_persistent_cve_cache(cve_cache_dir if is_local_mode else None)
    app.config.setdefault(
        'ALLOW_DEV_ORIGINS',
        str(os.environ.get('FWMIGRATE_ALLOW_DEV_ORIGIN', '')).strip().lower() in {'1', 'true', 'yes', 'on'},
    )
    app.config.setdefault(
        'API_RATE_LIMIT_PER_MINUTE',
        int(os.environ.get('FWMIGRATE_API_RATE_LIMIT_PER_MINUTE', '300' if is_local_mode else '30')),
    )
    app.config.setdefault(
        'MAX_CONCURRENT_REQUESTS',
        int(os.environ.get('FWMIGRATE_MAX_CONCURRENT_REQUESTS', '6' if is_local_mode else '2')),
    )
    app.config.setdefault(
        'MAX_CONCURRENT_EXPORTS',
        int(os.environ.get('FWMIGRATE_MAX_CONCURRENT_EXPORTS', '3' if is_local_mode else '2')),
    )
    from fwmigrate.collection.source_limits import (
        BROWSER_TSF_EXTRACT_BYTES,
        BROWSER_TSF_FILE_BYTES,
        BROWSER_TSF_MAX_MEMBERS,
        BROWSER_TSF_METADATA_BYTES,
        BROWSER_TSF_SCAN_BYTES,
        DEFAULT_CONFIG_MIB,
        DEFAULT_MAX_CONCURRENT_TSF_JOBS,
        DEFAULT_TSF_EXTRACT_BYTES,
        DEFAULT_TSF_FILE_BYTES,
        DEFAULT_TSF_MIB,
        MIB,
        REQUEST_OVERHEAD_BYTES,
        local_request_body_limit,
    )
    default_max_upload_mb = str(DEFAULT_CONFIG_MIB) if is_local_mode else '50'
    app.config.setdefault('MAX_UPLOAD_MB', int(os.environ.get('FWMIGRATE_MAX_UPLOAD_MB', default_max_upload_mb)))
    app.config.setdefault(
        'MAX_SOURCE_BYTES',
        app.config['MAX_UPLOAD_MB'] * MIB if is_local_mode else MAX_BYTES,
    )
    default_max_content_length = (
        local_request_body_limit(app.config['MAX_SOURCE_BYTES'])
        if is_local_mode
        else 2 * MAX_BYTES + REQUEST_OVERHEAD_BYTES
    )
    if app.config.get('MAX_CONTENT_LENGTH') is None:
        app.config['MAX_CONTENT_LENGTH'] = default_max_content_length
    default_tsf_max_mb = str(DEFAULT_TSF_MIB) if is_local_mode else '100'
    app.config.setdefault('TSF_MAX_ZIP_MB', int(os.environ.get('FWMIGRATE_TSF_MAX_ZIP_MB', default_tsf_max_mb)))
    app.config.setdefault('TSF_SESSION_TTL_HOURS', int(os.environ.get('FWMIGRATE_TSF_SESSION_TTL_HOURS', '6')))
    app.config.setdefault(
        'MAX_CONCURRENT_TSF_JOBS',
        1 if browser_runtime else int(os.environ.get('FWMIGRATE_MAX_CONCURRENT_TSF_JOBS', str(DEFAULT_MAX_CONCURRENT_TSF_JOBS))),
    )
    if browser_runtime:
        app.config['MAX_CONCURRENT_TSF_JOBS'] = 1
    app.config.setdefault('TSF_THREADED_EXECUTION', not browser_runtime)
    app.config.setdefault(
        'TSF_EXPORT_FORMATS',
        ['text', 'excel'] if browser_runtime else ['text', 'excel', 'word', 'pdf'],
    )
    app.config.setdefault(
        'TSF_MAX_EXTRACT_BYTES',
        BROWSER_TSF_EXTRACT_BYTES if browser_runtime else DEFAULT_TSF_EXTRACT_BYTES,
    )
    app.config.setdefault(
        'TSF_MAX_SINGLE_FILE_BYTES',
        BROWSER_TSF_FILE_BYTES if browser_runtime else DEFAULT_TSF_FILE_BYTES,
    )
    app.config.setdefault('TSF_MAX_SCAN_BYTES', BROWSER_TSF_SCAN_BYTES if browser_runtime else None)
    app.config.setdefault('TSF_MAX_MEMBERS', BROWSER_TSF_MAX_MEMBERS if browser_runtime else None)
    app.config.setdefault('TSF_MAX_METADATA_BYTES', BROWSER_TSF_METADATA_BYTES if browser_runtime else None)
    app.config.setdefault('TSF_STRICT_TOTAL_LIMIT', browser_runtime)
    app.config.setdefault('TSF_RETAINED_BYTES_BUDGET', BROWSER_TSF_EXTRACT_BYTES if browser_runtime else None)
    if browser_runtime:
        app.config['TSF_MAX_EXTRACT_BYTES'] = min(int(app.config['TSF_MAX_EXTRACT_BYTES']), BROWSER_TSF_EXTRACT_BYTES)
        app.config['TSF_MAX_SINGLE_FILE_BYTES'] = min(int(app.config['TSF_MAX_SINGLE_FILE_BYTES']), BROWSER_TSF_FILE_BYTES)
        if app.config['TSF_MAX_SCAN_BYTES'] is not None:
            app.config['TSF_MAX_SCAN_BYTES'] = min(int(app.config['TSF_MAX_SCAN_BYTES']), BROWSER_TSF_SCAN_BYTES)
        if app.config['TSF_MAX_MEMBERS'] is not None:
            app.config['TSF_MAX_MEMBERS'] = min(int(app.config['TSF_MAX_MEMBERS']), BROWSER_TSF_MAX_MEMBERS)
        if app.config['TSF_MAX_METADATA_BYTES'] is not None:
            app.config['TSF_MAX_METADATA_BYTES'] = min(int(app.config['TSF_MAX_METADATA_BYTES']), BROWSER_TSF_METADATA_BYTES)
        if app.config['TSF_RETAINED_BYTES_BUDGET'] is not None:
            app.config['TSF_RETAINED_BYTES_BUDGET'] = min(int(app.config['TSF_RETAINED_BYTES_BUDGET']), BROWSER_TSF_EXTRACT_BYTES)
    resolved_tsf_limits = {
        'max_extract_bytes': int(app.config['TSF_MAX_EXTRACT_BYTES']),
        'max_single_bytes': int(app.config['TSF_MAX_SINGLE_FILE_BYTES']),
        'strict_total_limit': bool(app.config['TSF_STRICT_TOTAL_LIMIT']),
    }
    if app.config['TSF_MAX_SCAN_BYTES'] is not None:
        resolved_tsf_limits['max_scan_bytes'] = int(app.config['TSF_MAX_SCAN_BYTES'])
    if app.config['TSF_MAX_MEMBERS'] is not None:
        resolved_tsf_limits['max_members'] = int(app.config['TSF_MAX_MEMBERS'])
    if app.config['TSF_MAX_METADATA_BYTES'] is not None:
        resolved_tsf_limits['max_metadata_bytes'] = int(app.config['TSF_MAX_METADATA_BYTES'])
    app.config.setdefault('TSF_EXTRACTION_LIMITS', resolved_tsf_limits)
    app.config.setdefault('TSF_MAX_ACTIVE_SESSIONS', 2 if browser_runtime else None)
    if os.environ.get('TSF_SESSIONS_DIR'):
        app.config.setdefault('TSF_SESSIONS_DIR', os.environ.get('TSF_SESSIONS_DIR'))
    register_request_controls(app)
    cache_max, cache_ttl = cache_settings_from_app(app)
    analysis_max_bytes, source_max_bytes = cache_byte_limits_from_app(app)
    max_concurrent_loads = cache_concurrency_limit_from_app(app)
    max_estimate_objects = cache_estimate_object_limit_from_app(app)
    app.extensions['analysis_cache'] = AnalysisCache(
        max_entries=cache_max,
        max_bytes=analysis_max_bytes,
        ttl_seconds=cache_ttl,
        max_concurrent_loads=max_concurrent_loads,
        max_estimate_objects=max_estimate_objects,
    )
    app.extensions['sealed_source_store'] = SealedSourceStore(
        max_entries=cache_max,
        max_bytes=source_max_bytes,
        ttl_seconds=cache_ttl,
    )
    app.extensions['source_session_store'] = SourceSessionStore(ttl_seconds=cache_ttl)
    app.extensions['source_session_coordinator'] = SourceSessionCoordinator(
        analysis_cache=app.extensions['analysis_cache'],
        sealed_source_store=app.extensions['sealed_source_store'],
        source_session_store=app.extensions['source_session_store'],
    )
    from fwmigrate.application.dependencies import build_application_dependencies
    from fwmigrate.collection import source_collectors

    app.extensions['application_dependencies'] = build_application_dependencies(
        source_reporters=source_reporters,
        source_collectors=app.config.get('SOURCE_COLLECTOR_REGISTRY') or source_collectors,
        conversion_pairs=conversion_pairs,
        analysis_cache=app.extensions['analysis_cache'],
        sealed_source_store=app.extensions['sealed_source_store'],
        source_session_store=app.extensions['source_session_store'],
        session_coordinator=app.extensions['source_session_coordinator'],
        max_source_bytes=app.config['MAX_SOURCE_BYTES'],
    )

    @app.after_request
    def _security_headers(response):
        response.headers.setdefault('Content-Security-Policy',
            "default-src 'self'; connect-src 'self'; img-src 'self' data: blob:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self'; font-src 'self' data:; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
        response.headers.setdefault('X-Content-Type-Options', 'nosniff')
        response.headers.setdefault('X-Frame-Options', 'DENY')
        response.headers.setdefault('Referrer-Policy', 'no-referrer')
        response.headers.setdefault('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        if request.is_secure:
            response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000')
        if request.path.startswith('/api/'):
            response.headers['Cache-Control'] = 'no-store, private'
            response.headers['Pragma'] = 'no-cache'
        return response

    @app.errorhandler(SourceCacheExpiredError)
    def _source_cache_expired(error):
        return jsonify({
            'success': False,
            'error': safe_validation_message(error, 'Cached source expired; please re-send configuration.'),
            'error_code': 'source_expired',
        }), 410

    @app.errorhandler(ValueError)
    def _invalid_request(error):
        return jsonify({'success': False, 'error': safe_validation_message(error, 'Invalid request')}), 400

    @app.errorhandler(Exception)
    def _unexpected_error(error):
        if isinstance(error, HTTPException):
            return error
        if type(error).__name__ == 'ValidationError' and type(error).__module__.startswith('pydantic'):
            return jsonify({'success': False, 'error': 'Invalid configuration fields'}), 400
        _LOGGER.error('Request processing failed')
        return jsonify({'success': False, 'error': 'Request processing failed', 'error_code': 'internal_error'}), 500

    is_browser_runtime = bool(app.config.get('BROWSER_RUNTIME', False))
    register_frontend_routes(app)
    register_source_routes(app, collector_registry=app.config.get('SOURCE_COLLECTOR_REGISTRY'))
    register_fmc_backup_routes(app)
    register_checkpoint_backup_routes(app)
    register_diagnostic_routes(app)
    register_sanitizer_routes(app)
    register_portable_cli_routes(app)
    register_simulator_routes(app)
    register_tsf_routes(app)
    if not is_browser_runtime:
        from fwmigrate.web_api.update import register_update_routes
        register_update_routes(app)
    register_reference_routes(app)
    if not is_browser_runtime:
        from fwmigrate.web_api.chat import register_chat_routes
        register_chat_routes(app)
    register_conversion_routes(app)

    @app.route('/api/session/reset', methods=['POST'])
    def reset_local_session():
        if not live_device_access_allowed(app):
            return jsonify({'success': False, 'error': 'Session reset is only allowed in local/desktop mode.'}), 403
        clear_app_temporary_state(app)
        return jsonify({'success': True})

    @app.route('/api/session/close', methods=['POST'])
    def close_local_session():
        if not live_device_access_allowed(app):
            return jsonify({'success': False, 'error': 'Session close is only allowed in local/desktop mode.'}), 403
        clear_app_temporary_state(app)
        return jsonify({'success': True})

    return app
