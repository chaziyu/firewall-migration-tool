"""Shared desktop runtime modules used by the headless server and legacy launcher."""

from __future__ import annotations

from .environment import _configure_environment, _resolve_frontend_dist
from .file_store import (
    MAX_DESKTOP_INLINE_OPEN_BYTES,
    MAX_DESKTOP_OPEN_BYTES,
    MAX_DESKTOP_SAVE_BYTES,
    _default_max_desktop_open_bytes,
    _DesktopOpenFileStore,
    _DesktopTransferStore,
)
from .file_stream import _OwnedFileStream
from .http_server import (
    _bind_local_server,
    _create_wsgiref_server,
    _waitress_max_request_body_size,
    _WaitressServerAdapter,
)
from .middleware import _STATIC_MIME_TYPES, _LazyFlaskWSGI
from .preferences import (
    _desktop_prefs_path,
    _load_last_save_dir,
    _load_last_upload_dir,
    _load_pref_dir,
    _save_last_save_dir,
    _save_last_upload_dir,
    _save_pref_dir,
)
from .startup import _wait_for_frontend_index, start_flask_boot_thread

__all__ = [
    "MAX_DESKTOP_INLINE_OPEN_BYTES",
    "MAX_DESKTOP_OPEN_BYTES",
    "MAX_DESKTOP_SAVE_BYTES",
    "_DesktopOpenFileStore",
    "_DesktopTransferStore",
    "_LazyFlaskWSGI",
    "_OwnedFileStream",
    "_STATIC_MIME_TYPES",
    "_WaitressServerAdapter",
    "_bind_local_server",
    "_configure_environment",
    "_create_wsgiref_server",
    "_default_max_desktop_open_bytes",
    "_desktop_prefs_path",
    "_load_last_save_dir",
    "_load_last_upload_dir",
    "_load_pref_dir",
    "_resolve_frontend_dist",
    "_save_last_save_dir",
    "_save_last_upload_dir",
    "_save_pref_dir",
    "_wait_for_frontend_index",
    "_waitress_max_request_body_size",
    "start_flask_boot_thread",
]
