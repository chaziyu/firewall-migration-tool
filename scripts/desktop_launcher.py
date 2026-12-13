"""Desktop launcher for bundling the frontend and Flask backend into a standalone app."""

from __future__ import annotations

import argparse
import base64
import ctypes
import json
import mimetypes
import os
import re
import secrets
import socketserver
import sys
import tempfile
import threading
import time
import webbrowser
from pathlib import Path
from typing import Any

from fwmigrate.web_support.static_cache import static_cache_control
from urllib.parse import unquote
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer


def _default_max_desktop_open_bytes() -> int:
    raw = os.environ.get("FWMIGRATE_TSF_MAX_ZIP_MB", "500")
    try:
        mb = int(raw)
    except (TypeError, ValueError):
        mb = 500
    return max(500, mb) * 1024 * 1024


MAX_DESKTOP_SAVE_BYTES = 100 * 1024 * 1024
MAX_DESKTOP_OPEN_BYTES = _default_max_desktop_open_bytes()
MAX_DESKTOP_INLINE_OPEN_BYTES = 8 * 1024 * 1024


class _DesktopOpenFileStore:
    """Thread-safe one-time token store for streaming large selected files over loopback."""

    def __init__(self, *, ttl_seconds: float = 120.0, max_entries: int = 8) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[Path, float]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [tok for tok, (_, expires_at) in self._entries.items() if expires_at <= now]
        for tok in expired:
            del self._entries[tok]

    def register(self, path: Path) -> str:
        """Register a local file path and return a short-lived one-time token."""
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            while len(self._entries) >= self._max_entries:
                oldest_tok = next(iter(self._entries))
                del self._entries[oldest_tok]
            token = secrets.token_urlsafe(24)
            self._entries[token] = (path, now + self._ttl_seconds)
            return token

    def consume(self, token: str) -> Path | None:
        """Consume a one-time token and return its path if valid and unexpired."""
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.pop(token, None)
        if entry is None:
            return None
        path, expires_at = entry
        if expires_at <= now:
            return None
        try:
            if not path.is_file():
                return None
        except OSError:
            return None
        return path


class _DesktopTransferStore:
    """Store bounded, one-time desktop export uploads as private temporary files."""

    def __init__(self, *, ttl_seconds: float = 120.0, max_entries: int = 8) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._temp_dir = tempfile.TemporaryDirectory(prefix="fwmigrate-transfer-")
        self._entries: dict[str, tuple[Path, float]] = {}
        self._pending = 0

    @staticmethod
    def _remove(path: Path) -> None:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass

    def _prune_locked(self, now: float) -> None:
        expired = [token for token, (_, expires_at) in self._entries.items() if expires_at <= now]
        for token in expired:
            path, _ = self._entries.pop(token)
            self._remove(path)

    def register_stream(self, stream: Any, size: int) -> str:
        if not 0 <= size <= MAX_DESKTOP_SAVE_BYTES:
            raise ValueError("Export exceeds desktop save size limit")
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            if len(self._entries) + self._pending >= self._max_entries:
                raise ValueError("Too many pending desktop transfers")
            self._pending += 1
        path = Path(self._temp_dir.name) / (secrets.token_hex(24) + ".bin")
        written = 0
        reserved = True
        try:
            with path.open("xb") as output:
                while written < size:
                    chunk = stream.read(min(1024 * 1024, size - written))
                    if not chunk:
                        raise ValueError("Export upload ended before its declared size")
                    output.write(chunk)
                    written += len(chunk)
                output.flush()
                os.fsync(output.fileno())
            with self._lock:
                self._pending -= 1
                reserved = False
                token = secrets.token_urlsafe(32)
                self._entries[token] = (path, now + self._ttl_seconds)
            return token
        except BaseException:
            if reserved:
                with self._lock:
                    self._pending -= 1
            self._remove(path)
            raise

    def consume(self, token: str) -> Path | None:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            entry = self._entries.pop(token, None)
        if entry is None:
            return None
        path, expires_at = entry
        if expires_at <= now or not path.is_file():
            self._remove(path)
            return None
        return path

    def discard(self, path: Path) -> None:
        self._remove(path)

    def discard_token(self, token: str) -> bool:
        with self._lock:
            entry = self._entries.pop(token, None)
        if entry is None:
            return False
        self._remove(entry[0])
        return True


def _desktop_prefs_path() -> Path:
    """Return the local JSON path used to persist desktop user preferences."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    else:
        base = Path.home() / ".config"
    return base / "FirewallMigrationTool" / "desktop_prefs.json"


def _load_pref_dir(key: str, path: Path | None = None) -> str:
    """Load a persisted directory path if it still exists on disk, else return empty string."""
    target = path or _desktop_prefs_path()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return ""
    if not isinstance(raw, dict):
        return ""
    directory = raw.get(key)
    if not isinstance(directory, str) or not directory.strip():
        return ""
    try:
        if Path(directory).is_dir():
            return directory
    except OSError:
        return ""
    return ""


def _save_pref_dir(key: str, directory: str, path: Path | None = None) -> None:
    """Persist a directory preference cleanly to local storage."""
    if not directory:
        return
    target = path or _desktop_prefs_path()
    existing: dict[str, Any] = {}
    try:
        loaded = json.loads(target.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            existing = loaded
    except (OSError, ValueError, TypeError):
        pass
    existing[key] = directory
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(existing, indent=2), encoding="utf-8")
    except OSError:
        pass


def _load_last_upload_dir(path: Path | None = None) -> str:
    """Load the persisted upload folder if it still exists on disk, else return empty string."""
    return _load_pref_dir("last_upload_dir", path)


def _save_last_upload_dir(directory: str, path: Path | None = None) -> None:
    """Persist the last opened upload folder cleanly to local storage."""
    _save_pref_dir("last_upload_dir", directory, path)


def _load_last_save_dir(path: Path | None = None) -> str:
    """Load the persisted export folder, falling back to native Downloads if unset."""
    saved = _load_pref_dir("last_save_dir", path)
    if saved:
        return saved
    try:
        from fwmigrate.web_support.desktop_downloads import get_downloads_dir

        return str(get_downloads_dir())
    except Exception:
        return ""


def _save_last_save_dir(directory: str, path: Path | None = None) -> None:
    """Persist the last saved export folder cleanly to local storage."""
    _save_pref_dir("last_save_dir", directory, path)


_SAVE_FILE_FILTER_LABELS: dict[str, str] = {
    ".xlsx": "Excel Workbook",
    ".csv": "CSV File",
    ".txt": "Text File",
    ".conf": "Configuration File",
    ".cfg": "Configuration File",
    ".set": "Configuration File",
    ".xml": "XML File",
    ".html": "HTML Report",
    ".htm": "HTML Report",
    ".json": "JSON File",
    ".zip": "ZIP Archive",
    ".tgz": "GZIP Archive",
    ".gz": "GZIP Archive",
    ".docx": "Word Document",
    ".pdf": "PDF Document",
}


def _save_file_types_for_name(filename: str) -> tuple[str, tuple[str, ...]]:
    """Return (expected_ext, pywebview file_types) for a save filename."""
    lowered_name = filename.lower()
    if lowered_name.endswith(".tar.gz"):
        expected_ext = ".tar.gz"
        label = "TAR GZ Archive"
    else:
        expected_ext = Path(filename).suffix
        ext_key = expected_ext.lower()
        label = _SAVE_FILE_FILTER_LABELS.get(ext_key, "")
        if not label and expected_ext:
            clean_ext = "".join(ch for ch in expected_ext.lstrip(".") if ch.isalnum())
            if clean_ext:
                label = f"{clean_ext.upper()} File"
    if expected_ext and label:
        ext_body = expected_ext.lstrip(".")
        if all(ch.isalnum() or ch == "." for ch in ext_body):
            return expected_ext, (f"{label} (*{expected_ext})", "All files (*.*)")
    return expected_ext, ("All files (*.*)",)


def _accept_to_file_types(accept: str) -> tuple[str, ...]:
    """Convert an HTML accept string (e.g. '.conf,.cfg') into pywebview file_types."""
    exts: list[str] = []
    seen: set[str] = set()
    for token in (accept or "").split(","):
        cleaned = token.strip()
        if not cleaned.startswith(".") or len(cleaned) < 2:
            continue
        suffix = cleaned[1:]
        if not all(ch.isalnum() or ch in ("-", "_") for ch in suffix):
            continue
        lowered = cleaned.lower()
        if lowered not in seen:
            seen.add(lowered)
            exts.append(cleaned)
    if exts:
        patterns = ";".join(f"*{ext}" for ext in exts)
        return (f"Configuration Files ({patterns})", "All files (*.*)")
    return ("All files (*.*)",)


class DesktopApi:
    """JS-callable bridge exposed to the desktop UI via pywebview."""

    def __init__(
        self,
        webview_module: Any = None,
        prefs_path: Path | None = None,
        open_file_store: _DesktopOpenFileStore | None = None,
        transfer_store: _DesktopTransferStore | None = None,
    ) -> None:
        self._webview = webview_module
        self._window: Any = None
        self._prefs_path = prefs_path
        self._open_file_store = open_file_store
        self._transfer_store = transfer_store

    def attach_window(self, window: Any) -> None:
        """Bind the created pywebview Window instance after window creation."""
        self._window = window

    def _decode_bounded_base64(self, content_base64: str) -> bytes:
        if not isinstance(content_base64, str):
            raise ValueError("Invalid export payload")
        # Base64 expands 3 bytes to 4 chars; reject oversized payloads before decoding.
        if len(content_base64) > (MAX_DESKTOP_SAVE_BYTES * 4 // 3) + 8:
            raise ValueError("Export exceeds desktop save size limit")
        raw = base64.b64decode(content_base64)
        if len(raw) > MAX_DESKTOP_SAVE_BYTES:
            raise ValueError("Export exceeds desktop save size limit")
        return raw

    def save_file(self, filename: str, content_base64: str) -> dict[str, object]:
        """Open a native Save dialog with a preserved extension and write the file."""
        if self._window is None:
            return {"saved": False, "cancelled": False, "error": "Window is not ready"}
        try:
            raw = self._decode_bounded_base64(content_base64)
        except ValueError as exc:
            return {"saved": False, "cancelled": False, "error": str(exc)}
        safe_name = Path(filename or "export.xlsx").name or "export.xlsx"
        expected_ext, file_types = _save_file_types_for_name(safe_name)

        file_dialog = getattr(self._webview, "FileDialog", None)
        save_dialog_type = getattr(file_dialog, "SAVE", getattr(self._webview, "SAVE_DIALOG", 30))
        initial_dir = _load_last_save_dir(self._prefs_path)
        selection = self._window.create_file_dialog(
            save_dialog_type,
            directory=initial_dir,
            save_filename=safe_name,
            file_types=file_types,
        )
        if not selection:
            return {"saved": False, "cancelled": True}

        chosen = selection[0] if isinstance(selection, (list, tuple)) else str(selection)
        target = Path(chosen)
        if expected_ext and not target.name.lower().endswith(expected_ext.lower()):
            target = target.with_name(f"{target.name}{expected_ext}")

        _save_last_save_dir(str(target.parent), self._prefs_path)
        target.write_bytes(raw)
        return {"saved": True, "cancelled": False, "path": str(target), "filename": target.name}

    def save_transfer(self, token: str, filename: str) -> dict[str, object]:
        """Save a registered binary stream through the native file dialog."""
        if self._window is None or self._transfer_store is None:
            return {"saved": False, "cancelled": False, "error": "Desktop transfer is not available"}
        source = self._transfer_store.consume(token)
        if source is None:
            return {"saved": False, "cancelled": False, "error": "Desktop transfer expired or was already used"}
        safe_name = Path(filename or "export.xlsx").name or "export.xlsx"
        expected_ext, file_types = _save_file_types_for_name(safe_name)
        file_dialog = getattr(self._webview, "FileDialog", None)
        save_dialog_type = getattr(file_dialog, "SAVE", getattr(self._webview, "SAVE_DIALOG", 30))
        try:
            selection = self._window.create_file_dialog(
                save_dialog_type,
                directory=_load_last_save_dir(self._prefs_path),
                save_filename=safe_name,
                file_types=file_types,
            )
            if not selection:
                return {"saved": False, "cancelled": True}
            chosen = selection[0] if isinstance(selection, (list, tuple)) else str(selection)
            target = Path(chosen)
            if expected_ext and not target.name.lower().endswith(expected_ext.lower()):
                target = target.with_name(target.name + expected_ext)
            _save_last_save_dir(str(target.parent), self._prefs_path)
            temp_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(prefix=".fwmigrate-", suffix=".tmp", dir=target.parent, delete=False) as output:
                    temp_path = Path(output.name)
                    with source.open("rb") as input_file:
                        while chunk := input_file.read(1024 * 1024):
                            output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                os.replace(temp_path, target)
            finally:
                if temp_path is not None:
                    self._transfer_store.discard(temp_path)
            return {"saved": True, "cancelled": False, "path": str(target), "filename": target.name}
        except OSError as exc:
            return {"saved": False, "cancelled": False, "error": str(exc)}
        finally:
            self._transfer_store.discard(source)

    def download_file(self, filename: str, content_base64: str) -> dict[str, object]:
        """Save file directly into native Windows Downloads with a unique filename (no manual prompt)."""
        from fwmigrate.web_support.desktop_downloads import get_downloads_dir, unique_export_path

        try:
            raw = self._decode_bounded_base64(content_base64)
        except ValueError as exc:
            return {"saved": False, "cancelled": False, "error": str(exc)}
        safe_name = Path(filename or "export.xlsx").name or "export.xlsx"
        stem = Path(safe_name).stem or "export"
        ext = Path(safe_name).suffix or ".xlsx"
        downloads_dir = get_downloads_dir()
        target = unique_export_path(downloads_dir, stem, ext)
        target.write_bytes(raw)
        return {"saved": True, "cancelled": False, "path": str(target), "filename": target.name}

    def open_file(self, accept: str = "") -> dict[str, object]:
        """Open a native file picker starting in the last used upload folder and return the file."""
        if self._window is None:
            return {"selected": False, "cancelled": False, "error": "Window is not ready"}

        file_dialog = getattr(self._webview, "FileDialog", None)
        open_dialog_type = getattr(file_dialog, "OPEN", getattr(self._webview, "OPEN_DIALOG", 10))
        initial_dir = _load_last_upload_dir(self._prefs_path)
        selection = self._window.create_file_dialog(
            open_dialog_type,
            directory=initial_dir,
            allow_multiple=False,
            file_types=_accept_to_file_types(accept),
        )
        if not selection:
            return {"selected": False, "cancelled": True}

        chosen = selection[0] if isinstance(selection, (list, tuple)) else str(selection)
        target = Path(chosen)
        _save_last_upload_dir(str(target.parent), self._prefs_path)

        try:
            file_size = target.stat().st_size
            if file_size > MAX_DESKTOP_OPEN_BYTES:
                return {
                    "selected": False,
                    "cancelled": False,
                    "error": f"Selected file exceeds the {MAX_DESKTOP_OPEN_BYTES // (1024 * 1024)} MB desktop upload size limit.",
                }
            if self._open_file_store is not None and file_size > MAX_DESKTOP_INLINE_OPEN_BYTES:
                token = self._open_file_store.register(target)
                return {
                    "selected": True,
                    "cancelled": False,
                    "filename": target.name,
                    "download_url": f"/_desktop_open/{token}",
                }
            raw = target.read_bytes()
        except OSError as exc:
            return {"selected": False, "cancelled": False, "error": str(exc)}

        return {
            "selected": True,
            "cancelled": False,
            "filename": target.name,
            "content_base64": base64.b64encode(raw).decode("ascii"),
        }


def _resolve_frontend_dist() -> Path:
    """Return the built frontend directory for frozen, Nuitka, and source runs."""
    env_dist = os.environ.get("FWMIGRATE_FRONTEND_DIST_DIR", "").strip()
    if env_dist:
        env_path = Path(env_dist)
        if env_path.is_dir():
            return env_path
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        meipass_dist = Path(sys._MEIPASS) / "frontend_dist"
        if meipass_dist.is_dir():
            return meipass_dist
    if "__compiled__" in globals() or getattr(sys, "frozen", False):
        exe_parent = Path(sys.executable).resolve().parent
        for candidate in (exe_parent / "frontend_dist", exe_parent.parent / "frontend_dist"):
            if candidate.is_dir():
                return candidate
        return Path(__file__).resolve().parent / "frontend_dist"
    return Path(__file__).resolve().parent.parent / "src" / "frontend" / "dist"


def _resolve_splash_image() -> Path | None:
    """Return the bundled splash PNG path for frozen, Nuitka, and source runs."""
    candidates: list[Path] = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(Path(sys._MEIPASS) / "assets" / "splash.png")
    if "__compiled__" in globals() or getattr(sys, "frozen", False):
        candidates.append(Path(sys.executable).resolve().parent / "assets" / "splash.png")
    candidates.append(Path(__file__).resolve().parent / "assets" / "splash.png")
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _enable_dpi_awareness() -> None:
    """Enable Per-Monitor V2 DPI awareness before creating any Win32 splash window."""
    if sys.platform != "win32" or "PYTEST_CURRENT_TEST" in os.environ:
        return
    try:
        user32 = ctypes.windll.user32
        user32.SetProcessDpiAwarenessContext.argtypes = [ctypes.c_void_p]
        user32.SetProcessDpiAwarenessContext.restype = ctypes.c_bool
        # DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (DPI_AWARENESS_CONTEXT)-4
        if user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4)):
            return
    except Exception:
        pass
    try:
        shcore = ctypes.windll.shcore
        shcore.SetProcessDpiAwareness.argtypes = [ctypes.c_int]
        shcore.SetProcessDpiAwareness.restype = ctypes.c_long
        if shcore.SetProcessDpiAwareness(2) == 0:  # PROCESS_PER_MONITOR_DPI_AWARE
            return
    except Exception:
        pass
    try:
        user32 = ctypes.windll.user32
        user32.SetProcessDPIAware.argtypes = []
        user32.SetProcessDPIAware.restype = ctypes.c_bool
        user32.SetProcessDPIAware()
    except Exception:
        pass


def _configure_environment() -> None:
    """Configure local-only mode and bundled frontend path before creating the Flask app."""
    os.environ.setdefault("FWMIGRATE_WEB_MODE", "local")
    os.environ["FWMIGRATE_FRONTEND_DIST_DIR"] = str(_resolve_frontend_dist())


def _get_primary_dpi_scale(primary_screen: Any) -> float:
    """Return the primary display DPI scale factor (>= 1.0)."""
    if sys.platform == "win32":
        try:
            dpi = int(ctypes.windll.user32.GetDpiForSystem())
            if dpi > 0:
                return max(1.0, dpi / 96.0)
        except Exception:
            pass
    try:
        scale = float(getattr(primary_screen, "scale", 1.0) or 1.0)
    except (TypeError, ValueError):
        scale = 1.0
    return max(1.0, scale)


def _window_state_path() -> Path:
    """Return the local JSON path used to persist desktop window size and maximized state."""
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local"))
    else:
        base = Path.home() / ".config"
    return base / "FirewallMigrationTool" / "window_state.json"


def _load_window_state(path: Path | None = None) -> dict[str, Any]:
    """Load persisted desktop window state, returning an empty dict if missing or invalid."""
    target = path or _window_state_path()
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    if not isinstance(raw, dict):
        return {}
    result: dict[str, Any] = {}
    if isinstance(raw.get("maximized"), bool):
        result["maximized"] = raw["maximized"]
    for key in ("width", "height"):
        val = raw.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val > 0:
            result[key] = val
    return result


def _save_window_state(state: dict[str, Any], path: Path | None = None) -> None:
    """Persist desktop window state cleanly to local storage."""
    target = path or _window_state_path()
    payload = {
        "maximized": bool(state.get("maximized", False)),
        "width": int(state.get("width", 1200)),
        "height": int(state.get("height", 760)),
    }
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    except OSError:
        pass


def _compute_window_geometry(
    webview_module: Any,
    saved_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute a logical-pixel window size fitted to the primary screen so pywebview centers it."""
    saved = saved_state or {}
    screens = getattr(webview_module, "screens", None) or []
    if not screens:
        default_w, default_h = 1200, 760
        max_w, max_h = 3840, 2160
    else:
        primary = screens[0]
        screen_w = int(getattr(primary, "width", 1440))
        screen_h = int(getattr(primary, "height", 900))
        dpi_scale = _get_primary_dpi_scale(primary)
        logical_w = max(1, int(round(screen_w / dpi_scale)))
        logical_h = max(1, int(round(screen_h / dpi_scale)))
        default_w = max(1, min(1440, int(logical_w * 0.88)))
        default_h = max(1, min(900, int(logical_h * 0.85)))
        max_w, max_h = logical_w, logical_h

    saved_w = saved.get("width")
    saved_h = saved.get("height")
    if isinstance(saved_w, int) and isinstance(saved_h, int) and saved_w > 0 and saved_h > 0:
        min_w = min(800, max_w)
        min_h = min(600, max_h)
        width = max(min_w, min(max_w, saved_w))
        height = max(min_h, min(max_h, saved_h))
    else:
        width = default_w
        height = default_h

    # Omit x, y, and screen so WinForms uses CenterScreen on the primary monitor's WorkingArea.
    geometry: dict[str, Any] = {
        "width": width,
        "height": height,
        "min_size": (min(800, width), min(600, height)),
    }
    if saved.get("maximized") is True:
        geometry["maximized"] = True
    return geometry


def _close_splash() -> None:
    """Close any active native or PyInstaller splash screen."""
    global _active_splash
    splash = _active_splash
    _active_splash = None
    if splash is not None:
        try:
            splash.close()
        except Exception:
            pass
    try:
        import pyi_splash  # type: ignore[import-not-found]
    except ImportError:
        return
    try:
        pyi_splash.close()
    except Exception:
        pass


class _NativeSplash:
    """Lightweight borderless Win32 splash window shown during desktop startup."""

    _instance_seq = 0

    def __init__(
        self,
        title: str = "Firewall Migration Tool",
        subtitle: str = "Starting local service, please wait...",
        *,
        image_path: Path | None = None,
    ) -> None:
        self._title = title
        self._subtitle = subtitle
        self._image_path = image_path
        self._lock = threading.Lock()
        self._closed = False
        self._hwnd: int | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._wndproc_ref: Any = None
        _NativeSplash._instance_seq += 1
        self._class_name = f"FwMigrateSplash_{os.getpid()}_{_NativeSplash._instance_seq}"

    def start(self) -> None:
        """Launch the splash UI message loop on a daemon thread."""
        if sys.platform != "win32":
            self._ready.set()
            return
        with self._lock:
            if self._closed or self._thread is not None:
                return
            self._thread = threading.Thread(target=self._run, name="fwmigrate-splash", daemon=True)
            self._thread.start()
        self._ready.wait(timeout=0.5)

    def close(self) -> None:
        """Close the splash window safely from any thread."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            hwnd = self._hwnd
        if hwnd and sys.platform == "win32":
            try:
                user32 = ctypes.windll.user32
                user32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
                user32.PostMessageW.restype = ctypes.c_int
                user32.PostMessageW(ctypes.c_void_p(hwnd), 0x0010, 0, 0)  # WM_CLOSE
            except Exception:
                pass
        thread = self._thread
        if thread is not None and thread is not threading.current_thread() and thread.is_alive():
            thread.join(timeout=1.0)

    def _run(self) -> None:
        try:
            self._run_win32_loop()
        except Exception:
            self._ready.set()

    def _run_win32_loop(self) -> None:
        from ctypes import wintypes

        user32 = ctypes.windll.user32
        gdi32 = ctypes.windll.gdi32
        kernel32 = ctypes.windll.kernel32

        LRESULT = ctypes.c_ssize_t
        WPARAM = ctypes.c_size_t
        LPARAM = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

        class WNDCLASSEXW(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.UINT),
                ("style", wintypes.UINT),
                ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int),
                ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON),
                ("hCursor", wintypes.HANDLE),
                ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR),
                ("lpszClassName", wintypes.LPCWSTR),
                ("hIconSm", wintypes.HICON),
            ]

        class PAINTSTRUCT(ctypes.Structure):
            _fields_ = [
                ("hdc", wintypes.HDC),
                ("fErase", wintypes.BOOL),
                ("rcPaint", wintypes.RECT),
                ("fRestore", wintypes.BOOL),
                ("fIncUpdate", wintypes.BOOL),
                ("rgbReserved", ctypes.c_byte * 32),
            ]

        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
        user32.DefWindowProcW.restype = LRESULT
        user32.RegisterClassExW.argtypes = [ctypes.POINTER(WNDCLASSEXW)]
        user32.RegisterClassExW.restype = wintypes.ATOM
        user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
        user32.UnregisterClassW.restype = wintypes.BOOL
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.HWND, wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
        ]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.DestroyWindow.argtypes = [wintypes.HWND]
        user32.DestroyWindow.restype = wintypes.BOOL
        user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        user32.ShowWindow.restype = wintypes.BOOL
        user32.UpdateWindow.argtypes = [wintypes.HWND]
        user32.UpdateWindow.restype = wintypes.BOOL
        user32.GetSystemMetrics.argtypes = [ctypes.c_int]
        user32.GetSystemMetrics.restype = ctypes.c_int
        user32.LoadCursorW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
        user32.LoadCursorW.restype = wintypes.HANDLE
        user32.BeginPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
        user32.BeginPaint.restype = wintypes.HDC
        user32.EndPaint.argtypes = [wintypes.HWND, ctypes.POINTER(PAINTSTRUCT)]
        user32.EndPaint.restype = wintypes.BOOL
        user32.FillRect.argtypes = [wintypes.HDC, ctypes.POINTER(wintypes.RECT), wintypes.HBRUSH]
        user32.FillRect.restype = ctypes.c_int
        user32.DrawTextW.argtypes = [wintypes.HDC, wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(wintypes.RECT), wintypes.UINT]
        user32.DrawTextW.restype = ctypes.c_int
        user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        user32.GetMessageW.restype = ctypes.c_int
        user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.TranslateMessage.restype = wintypes.BOOL
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user32.DispatchMessageW.restype = LRESULT
        user32.PostQuitMessage.argtypes = [ctypes.c_int]
        user32.PostQuitMessage.restype = None

        gdi32.CreateSolidBrush.argtypes = [wintypes.DWORD]
        gdi32.CreateSolidBrush.restype = wintypes.HBRUSH
        gdi32.CreateFontW.argtypes = [
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
            wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
            wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.LPCWSTR,
        ]
        gdi32.CreateFontW.restype = wintypes.HFONT
        gdi32.SelectObject.argtypes = [wintypes.HDC, wintypes.HGDIOBJ]
        gdi32.SelectObject.restype = wintypes.HGDIOBJ
        gdi32.SetBkMode.argtypes = [wintypes.HDC, ctypes.c_int]
        gdi32.SetBkMode.restype = ctypes.c_int
        gdi32.SetTextColor.argtypes = [wintypes.HDC, wintypes.DWORD]
        gdi32.SetTextColor.restype = wintypes.DWORD
        gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
        gdi32.DeleteObject.restype = wintypes.BOOL

        scale = _get_primary_dpi_scale(None)
        width = int(round(360 * scale))
        height = int(round(124 * scale))
        accent_h = max(3, int(round(4 * scale)))
        pad_x = int(round(22 * scale))

        gdiplus = None
        gdip_token = ctypes.c_size_t(0)
        gdip_started = False
        gdip_image = ctypes.c_void_p()

        if self._image_path is not None and self._image_path.is_file():
            try:
                class GdiplusStartupInput(ctypes.Structure):
                    _fields_ = [
                        ("GdiplusVersion", wintypes.UINT),
                        ("DebugEventCallback", ctypes.c_void_p),
                        ("SuppressBackgroundThread", wintypes.BOOL),
                        ("SuppressExternalCodecs", wintypes.BOOL),
                    ]

                gdiplus = ctypes.windll.gdiplus
                gdiplus.GdiplusStartup.argtypes = [
                    ctypes.POINTER(ctypes.c_size_t),
                    ctypes.POINTER(GdiplusStartupInput),
                    ctypes.c_void_p,
                ]
                gdiplus.GdiplusStartup.restype = ctypes.c_int
                gdiplus.GdiplusShutdown.argtypes = [ctypes.c_size_t]
                gdiplus.GdiplusShutdown.restype = None
                gdiplus.GdipLoadImageFromFile.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
                gdiplus.GdipLoadImageFromFile.restype = ctypes.c_int
                gdiplus.GdipGetImageWidth.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)]
                gdiplus.GdipGetImageWidth.restype = ctypes.c_int
                gdiplus.GdipGetImageHeight.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.UINT)]
                gdiplus.GdipGetImageHeight.restype = ctypes.c_int
                gdiplus.GdipCreateFromHDC.argtypes = [wintypes.HDC, ctypes.POINTER(ctypes.c_void_p)]
                gdiplus.GdipCreateFromHDC.restype = ctypes.c_int
                gdiplus.GdipSetInterpolationMode.argtypes = [ctypes.c_void_p, ctypes.c_int]
                gdiplus.GdipSetInterpolationMode.restype = ctypes.c_int
                gdiplus.GdipDrawImageRectI.argtypes = [
                    ctypes.c_void_p, ctypes.c_void_p,
                    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                ]
                gdiplus.GdipDrawImageRectI.restype = ctypes.c_int
                gdiplus.GdipDeleteGraphics.argtypes = [ctypes.c_void_p]
                gdiplus.GdipDeleteGraphics.restype = ctypes.c_int
                gdiplus.GdipDisposeImage.argtypes = [ctypes.c_void_p]
                gdiplus.GdipDisposeImage.restype = ctypes.c_int

                startup_input = GdiplusStartupInput(1, None, False, False)
                if gdiplus.GdiplusStartup(ctypes.byref(gdip_token), ctypes.byref(startup_input), None) == 0:
                    gdip_started = True
                    if gdiplus.GdipLoadImageFromFile(str(self._image_path), ctypes.byref(gdip_image)) == 0 and gdip_image.value:
                        img_w = wintypes.UINT(0)
                        img_h = wintypes.UINT(0)
                        if (
                            gdiplus.GdipGetImageWidth(gdip_image, ctypes.byref(img_w)) == 0
                            and gdiplus.GdipGetImageHeight(gdip_image, ctypes.byref(img_h)) == 0
                            and img_w.value > 0
                            and img_h.value > 0
                        ):
                            width = int(round(img_w.value * scale))
                            height = int(round(img_h.value * scale))
                        else:
                            gdiplus.GdipDisposeImage(gdip_image)
                            gdip_image = ctypes.c_void_p()
                    else:
                        gdip_image = ctypes.c_void_p()
            except Exception:
                if gdip_image.value and gdiplus is not None:
                    try:
                        gdiplus.GdipDisposeImage(gdip_image)
                    except Exception:
                        pass
                gdip_image = ctypes.c_void_p()
                if gdip_started and gdiplus is not None:
                    try:
                        gdiplus.GdiplusShutdown(gdip_token)
                    except Exception:
                        pass
                    gdip_started = False

        bg_brush = gdi32.CreateSolidBrush(0x00FFFFFF)
        accent_brush = gdi32.CreateSolidBrush(0x00EB6325)  # #2563EB in COLORREF (0x00BBGGRR)
        title_font = gdi32.CreateFontW(-int(round(16 * scale)), 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI")
        sub_font = gdi32.CreateFontW(-int(round(12 * scale)), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI")

        def _wndproc(hwnd: Any, msg: int, wparam: int, lparam: int) -> int:
            if msg == 0x000F:  # WM_PAINT
                ps = PAINTSTRUCT()
                hdc = user32.BeginPaint(hwnd, ctypes.byref(ps))
                try:
                    if gdip_image.value and gdiplus is not None:
                        graphics = ctypes.c_void_p()
                        if gdiplus.GdipCreateFromHDC(hdc, ctypes.byref(graphics)) == 0 and graphics.value:
                            try:
                                gdiplus.GdipSetInterpolationMode(graphics, 7)  # HighQualityBicubic
                                gdiplus.GdipDrawImageRectI(graphics, gdip_image, 0, 0, width, height)
                            finally:
                                gdiplus.GdipDeleteGraphics(graphics)
                    else:
                        user32.FillRect(hdc, ctypes.byref(wintypes.RECT(0, 0, width, height)), bg_brush)
                        user32.FillRect(hdc, ctypes.byref(wintypes.RECT(0, 0, width, accent_h)), accent_brush)
                        gdi32.SetBkMode(hdc, 1)  # TRANSPARENT
                        old_font = gdi32.SelectObject(hdc, title_font)
                        gdi32.SetTextColor(hdc, 0x002A170F)  # #0F172A
                        user32.DrawTextW(
                            hdc,
                            self._title,
                            -1,
                            ctypes.byref(wintypes.RECT(pad_x, int(round(28 * scale)), width - pad_x, int(round(62 * scale)))),
                            0x00000020,  # DT_SINGLELINE
                        )
                        gdi32.SelectObject(hdc, sub_font)
                        gdi32.SetTextColor(hdc, 0x008B7464)  # #64748B
                        user32.DrawTextW(
                            hdc,
                            self._subtitle,
                            -1,
                            ctypes.byref(wintypes.RECT(pad_x, int(round(64 * scale)), width - pad_x, int(round(98 * scale)))),
                            0x00000020,  # DT_SINGLELINE
                        )
                        if old_font:
                            gdi32.SelectObject(hdc, old_font)
                finally:
                    user32.EndPaint(hwnd, ctypes.byref(ps))
                return 0
            if msg == 0x0010:  # WM_CLOSE
                user32.DestroyWindow(hwnd)
                return 0
            if msg == 0x0002:  # WM_DESTROY
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

        self._wndproc_ref = WNDPROC(_wndproc)
        hinstance = kernel32.GetModuleHandleW(None)
        wc = WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(WNDCLASSEXW)
        wc.style = 0x0003  # CS_HREDRAW | CS_VREDRAW
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinstance
        wc.hCursor = user32.LoadCursorW(None, ctypes.c_void_p(32650))  # IDC_APPSTARTING
        wc.hbrBackground = bg_brush
        wc.lpszClassName = self._class_name

        atom = user32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            self._ready.set()
            if gdip_image.value and gdiplus is not None:
                try:
                    gdiplus.GdipDisposeImage(gdip_image)
                except Exception:
                    pass
            if gdip_started and gdiplus is not None:
                try:
                    gdiplus.GdiplusShutdown(gdip_token)
                except Exception:
                    pass
            for obj in (bg_brush, accent_brush, title_font, sub_font):
                if obj:
                    gdi32.DeleteObject(obj)
            return

        hwnd = None
        try:
            with self._lock:
                if self._closed:
                    self._ready.set()
                    return
            screen_w = user32.GetSystemMetrics(0) or 1440
            screen_h = user32.GetSystemMetrics(1) or 900
            pos_x = max(0, (screen_w - width) // 2)
            pos_y = max(0, (screen_h - height) // 2)
            window_style = 0x80000000 if gdip_image.value else 0x80800000  # WS_POPUP or WS_POPUP | WS_BORDER
            hwnd = user32.CreateWindowExW(
                0x00000088,  # WS_EX_TOPMOST | WS_EX_TOOLWINDOW
                self._class_name,
                self._title,
                window_style,
                pos_x,
                pos_y,
                width,
                height,
                None,
                None,
                hinstance,
                None,
            )
            if not hwnd:
                self._ready.set()
                return
            with self._lock:
                if self._closed:
                    user32.DestroyWindow(hwnd)
                    self._ready.set()
                    return
                self._hwnd = int(hwnd)
            user32.ShowWindow(hwnd, 5)  # SW_SHOW
            user32.UpdateWindow(hwnd)
            self._ready.set()

            msg = wintypes.MSG()
            while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg))
                user32.DispatchMessageW(ctypes.byref(msg))
        finally:
            with self._lock:
                self._hwnd = None
            self._ready.set()
            try:
                user32.UnregisterClassW(self._class_name, hinstance)
            except Exception:
                pass
            if gdip_image.value and gdiplus is not None:
                try:
                    gdiplus.GdipDisposeImage(gdip_image)
                except Exception:
                    pass
            if gdip_started and gdiplus is not None:
                try:
                    gdiplus.GdiplusShutdown(gdip_token)
                except Exception:
                    pass
            for obj in (bg_brush, accent_brush, title_font, sub_font):
                if obj:
                    try:
                        gdi32.DeleteObject(obj)
                    except Exception:
                        pass


_active_splash: _NativeSplash | None = None


def _start_native_splash() -> None:
    """Show an immediate native startup splash on Windows when pyi_splash is absent."""
    global _active_splash
    if sys.platform != "win32" or "PYTEST_CURRENT_TEST" in os.environ:
        return
    try:
        import pyi_splash  # type: ignore[import-not-found]  # noqa: F401
        return
    except ImportError:
        pass
    _enable_dpi_awareness()
    try:
        splash = _NativeSplash(image_path=_resolve_splash_image())
        _active_splash = splash
        splash.start()
    except Exception:
        _active_splash = None


_STATIC_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".ico": "image/x-icon",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
}


class _ThreadedWSGIServer(socketserver.ThreadingMixIn, WSGIServer):
    """Threaded stdlib WSGI server so static-first boot needs no werkzeug import."""

    daemon_threads = True
    allow_reuse_address = True


class _QuietWSGIRequestHandler(WSGIRequestHandler):
    """Suppress per-request stderr logging during desktop app operation."""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _OwnedFileStream:
    """Close and remove a one-time temporary file even if the response is never read."""

    def __init__(self, stream: Any, path: Path, store: _DesktopTransferStore, on_close: Any = None) -> None:
        self._stream = stream
        self._path = path
        self._store = store
        self._on_close = on_close
        self._closed = False

    def __iter__(self):
        try:
            while True:
                chunk = self._stream.read(1024 * 1024)
                if not chunk:
                    break
                yield chunk
        finally:
            self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._stream.close()
        finally:
            try:
                self._store.discard(self._path)
            finally:
                if self._on_close is not None:
                    self._on_close()


class _LazyFlaskWSGI:
    """Serve frontend_dist immediately while Flask finishes booting in parallel."""

    def __init__(
        self,
        dist_dir: Path,
        flask_ready: threading.Event,
        flask_state: dict[str, Any],
        open_file_store: _DesktopOpenFileStore | None = None,
        transfer_store: _DesktopTransferStore | None = None,
        desktop_token: str | None = None,
        require_desktop_token: bool = False,
        startup_wait_timeout: float = 5.0,
    ) -> None:
        self._dist_dir = dist_dir
        self._flask_ready = flask_ready
        self._flask_state = flask_state
        self._open_file_store = open_file_store
        self._transfer_store = transfer_store
        self._desktop_token = desktop_token
        self._require_desktop_token = require_desktop_token
        self._startup_wait_timeout = max(0.0, startup_wait_timeout)

    def _has_desktop_token(self, environ: dict[str, Any]) -> bool:
        provided = str(environ.get("HTTP_X_DESKTOP_TOKEN") or "")
        return bool(self._desktop_token and provided.isascii() and secrets.compare_digest(provided, self._desktop_token))

    def _delegate_to_flask(self, environ: dict[str, Any], start_response: Any) -> Any:
        if not self._flask_ready.wait(self._startup_wait_timeout):
            body = b"Backend initialization is still in progress."
            start_response(
                "503 Service Unavailable",
                [
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Content-Length", str(len(body))),
                    ("Cache-Control", "no-store, private"),
                    ("Retry-After", "1"),
                ],
            )
            return [body]
        if "error" in self._flask_state:
            body = b"Backend initialization failed."
            start_response(
                "500 Internal Server Error",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        return self._flask_state["app"](environ, start_response)

    def _serve_desktop_open(
        self,
        method: str,
        path_info: str,
        start_response: Any,
    ) -> Any:
        if method != "GET":
            body = b"Method Not Allowed"
            start_response(
                "405 Method Not Allowed",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        token = path_info[len("/_desktop_open/"):]
        if not token or "/" in token or self._open_file_store is None:
            body = b"Not Found"
            start_response(
                "404 Not Found",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        target = self._open_file_store.consume(token)
        if target is None:
            body = b"Not Found"
            start_response(
                "404 Not Found",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        try:
            size = target.stat().st_size
            fh = target.open("rb")
        except OSError:
            body = b"Not Found"
            start_response(
                "404 Not Found",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(body)))],
            )
            return [body]
        start_response(
            "200 OK",
            [
                ("Content-Type", "application/octet-stream"),
                ("Content-Length", str(size)),
                ("Cache-Control", "no-store"),
            ],
        )

        def _stream() -> Any:
            with fh:
                while True:
                    chunk = fh.read(1024 * 1024)
                    if not chunk:
                        break
                    yield chunk

        return _stream()

    def _register_desktop_open(
        self,
        environ: dict[str, Any],
        method: str,
        start_response: Any,
    ) -> Any:
        def _json_error(status: str, message: str) -> list[bytes]:
            body = json.dumps({"error": message}).encode("utf-8")
            start_response(
                status,
                [
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("Content-Length", str(len(body))),
                    ("Cache-Control", "no-store"),
                ],
            )
            return [body]

        if method != "POST":
            return _json_error("405 Method Not Allowed", "Method Not Allowed")
        if self._open_file_store is None or not self._has_desktop_token(environ):
            return _json_error("403 Forbidden", "Forbidden")

        raw_len = str(environ.get("CONTENT_LENGTH") or "").strip()
        wsgi_input = environ.get("wsgi.input")
        if wsgi_input is None:
            return _json_error("400 Bad Request", "Missing request body")
        try:
            if raw_len:
                length = int(raw_len)
                if length <= 0 or length > 16384:
                    return _json_error("400 Bad Request", "Invalid request body size")
                raw_body = wsgi_input.read(length)
            else:
                raw_body = wsgi_input.read(16385)
                if len(raw_body) > 16384:
                    return _json_error("400 Bad Request", "Request body too large")
            payload = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, OSError):
            return _json_error("400 Bad Request", "Invalid JSON payload")

        if not isinstance(payload, dict) or not isinstance(payload.get("path"), str) or not payload["path"].strip():
            return _json_error("400 Bad Request", "Missing file path")

        target = Path(payload["path"])
        try:
            if not target.is_file():
                return _json_error("404 Not Found", "File not found")
            if target.stat().st_size > MAX_DESKTOP_OPEN_BYTES:
                return _json_error("400 Bad Request", "File exceeds desktop upload size limit")
        except OSError:
            return _json_error("404 Not Found", "File not found")

        token = self._open_file_store.register(target)
        body = json.dumps({"token": token}).encode("utf-8")
        start_response(
            "200 OK",
            [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
            ],
        )
        return [body]

    def _same_origin(self, environ: dict[str, Any]) -> bool:
        origin = str(environ.get("HTTP_ORIGIN") or "")
        host = str(environ.get("HTTP_HOST") or "")
        return bool(origin and host and origin == f"http://{host}")

    def _enter_transfer_request(self) -> Any:
        """Enter Flask's updater drain gate once the app has initialized."""
        self._flask_ready.wait()
        app = self._flask_state.get("app")
        if app is None:
            return None
        controls = app.extensions.get("request_controls", {})
        gate = controls.get("shutdown_gate")
        if gate is None:
            return None
        return gate if gate.enter() else False

    def _register_desktop_transfer(
        self,
        environ: dict[str, Any],
        method: str,
        start_response: Any,
    ) -> Any:
        def _respond(status: str, payload: dict[str, Any]) -> list[bytes]:
            body = json.dumps(payload).encode("utf-8")
            start_response(status, [
                ("Content-Type", "application/json; charset=utf-8"),
                ("Content-Length", str(len(body))),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ])
            return [body]

        if method != "POST":
            return _respond("405 Method Not Allowed", {"error": "Method Not Allowed"})
        if self._transfer_store is None or not self._same_origin(environ):
            return _respond("403 Forbidden", {"error": "Forbidden"})
        raw_size = str(environ.get("CONTENT_LENGTH") or "").strip()
        if not raw_size.isascii() or not raw_size.isdecimal():
            return _respond("411 Length Required", {"error": "Content-Length is required"})
        size = int(raw_size)
        if size > MAX_DESKTOP_SAVE_BYTES:
            return _respond("413 Content Too Large", {"error": "Export exceeds desktop save size limit"})
        stream = environ.get("wsgi.input")
        if stream is None:
            return _respond("400 Bad Request", {"error": "Missing request body"})
        gate = self._enter_transfer_request()
        if gate is False:
            return _respond("503 Service Unavailable", {"error": "Application is shutting down"})
        try:
            token = self._transfer_store.register_stream(stream, size)
        except ValueError as exc:
            status = "413 Content Too Large" if "limit" in str(exc).lower() else "400 Bad Request"
            return _respond(status, {"error": str(exc)})
        except OSError:
            return _respond("500 Internal Server Error", {"error": "Could not stage desktop export"})
        finally:
            if gate is not None:
                gate.leave()
        return _respond("201 Created", {"token": token, "size": size})

    def _serve_desktop_transfer(
        self,
        method: str,
        path_info: str,
        start_response: Any,
    ) -> Any:
        token = path_info[len("/_desktop_transfer/"):]
        if method == "DELETE":
            if self._transfer_store is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
                start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
                return [b""]
            if not self._transfer_store.discard_token(token):
                start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
                return [b""]
            start_response("204 No Content", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            return [b""]
        if method != "GET":
            start_response("405 Method Not Allowed", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            return [b""]
        if self._transfer_store is None or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
            start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            return [b""]
        gate = self._enter_transfer_request()
        if gate is False:
            start_response("503 Service Unavailable", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            return [b""]
        path = self._transfer_store.consume(token)
        if path is None:
            start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            if gate is not None:
                gate.leave()
            return [b""]
        try:
            size = path.stat().st_size
            stream = path.open("rb")
        except OSError:
            self._transfer_store.discard(path)
            start_response("404 Not Found", [("Content-Length", "0"), ("Cache-Control", "no-store")])
            if gate is not None:
                gate.leave()
            return [b""]
        start_response("200 OK", [
            ("Content-Type", "application/octet-stream"),
            ("Content-Length", str(size)),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ])

        return _OwnedFileStream(stream, path, self._transfer_store, gate.leave if gate is not None else None)

    def __call__(self, environ: dict[str, Any], start_response: Any) -> Any:
        if self._require_desktop_token and not self._has_desktop_token(environ):
            start_response(
                "403 Forbidden",
                [("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", "9"), ("Cache-Control", "no-store")],
            )
            return [b"Forbidden"]
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path_info = str(environ.get("PATH_INFO", "/") or "/")
        if self._open_file_store is not None and path_info == "/_desktop_open/register":
            return self._register_desktop_open(environ, method, start_response)
        if self._open_file_store is not None and path_info.startswith("/_desktop_open/"):
            return self._serve_desktop_open(method, path_info, start_response)
        if path_info == "/_desktop_transfer/register":
            return self._register_desktop_transfer(environ, method, start_response)
        if path_info.startswith("/_desktop_transfer/"):
            return self._serve_desktop_transfer(method, path_info, start_response)
        if self._flask_ready.is_set():
            return self._delegate_to_flask(environ, start_response)
        if method in ("GET", "HEAD") and not path_info.startswith("/api/"):
            rel = unquote(path_info.lstrip("/"))
            base = self._dist_dir.resolve()
            if not rel:
                candidate = base / "index.html"
            else:
                candidate = (base / rel).resolve()
                if not candidate.is_relative_to(base):
                    return self._delegate_to_flask(environ, start_response)
                if candidate.is_dir():
                    candidate = candidate / "index.html"
                elif not candidate.is_file() and "." not in Path(rel).name:
                    candidate = base / "index.html"
            if candidate.is_file():
                data = candidate.read_bytes()
                suffix = candidate.suffix.lower()
                mime = _STATIC_MIME_TYPES.get(suffix) or mimetypes.guess_type(str(candidate))[0] or "application/octet-stream"
                start_response(
                    "200 OK",
                    [
                        ("Content-Type", mime),
                        ("Content-Length", str(len(data))),
                        ("Cache-Control", static_cache_control(str(candidate))),
                    ],
                )
                return [] if method == "HEAD" else [data]

        return self._delegate_to_flask(environ, start_response)


def _start_backend_async() -> tuple[threading.Event, dict[str, object]]:
    """Bind the loopback HTTP server immediately and initialize Flask in parallel."""
    ready = threading.Event()
    state: dict[str, object] = {}
    flask_ready = threading.Event()
    flask_state: dict[str, Any] = {}

    def _boot_flask() -> None:
        try:
            from fwmigrate.web import create_app

            flask_state["app"] = create_app()
        except BaseException as exc:  # pragma: no cover - surfaced on request
            flask_state["error"] = exc
        finally:
            flask_ready.set()

    def _boot() -> None:
        try:
            dist_dir = _resolve_frontend_dist()
            open_file_store = _DesktopOpenFileStore()
            transfer_store = _DesktopTransferStore()
            wsgi_app = _LazyFlaskWSGI(
                dist_dir,
                flask_ready,
                flask_state,
                open_file_store=open_file_store,
                transfer_store=transfer_store,
            )
            server = None
            for candidate_port in (5000, 5001, 5002, 5003, 5004, 5005, 0):
                try:
                    server = _ThreadedWSGIServer(
                        ("127.0.0.1", candidate_port),
                        _QuietWSGIRequestHandler,
                    )
                    server.set_app(wsgi_app)
                    break
                except OSError:
                    continue
            assert server is not None
            server_thread = threading.Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            state["server"] = server
            state["server_thread"] = server_thread
            state["open_file_store"] = open_file_store
            state["transfer_store"] = transfer_store
            state["url"] = f"http://127.0.0.1:{server.server_port}/"
            threading.Thread(target=_boot_flask, daemon=True).start()
        except BaseException as exc:  # pragma: no cover - surfaced on main thread
            state["error"] = exc
        finally:
            ready.set()

    threading.Thread(target=_boot, daemon=True).start()
    return ready, state


def _set_app_user_model_id() -> None:
    """Bind a stable Windows AppUserModelID so taskbar grouping uses the app icon."""
    if sys.platform != "win32" or "PYTEST_CURRENT_TEST" in os.environ:
        return
    try:
        shell32 = ctypes.windll.shell32
        shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [ctypes.c_wchar_p]
        shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.c_long
        shell32.SetCurrentProcessExplicitAppUserModelID("FirewallMigrationTool.Desktop")
    except Exception:
        pass


def _apply_edge_settings_object(settings: Any) -> None:
    """Apply native desktop ICoreWebView2Settings lock-downs safely."""
    if settings is None:
        return
    for attr, value in (
        ("AreDefaultContextMenusEnabled", False),
        ("AreDevToolsEnabled", False),
        ("AreBrowserAcceleratorKeysEnabled", False),
        ("IsZoomControlEnabled", False),
        ("IsStatusBarEnabled", False),
        ("IsSwipeNavigationEnabled", False),
        ("IsPinchZoomEnabled", False),
        ("IsGeneralAutofillEnabled", False),
        ("IsPasswordAutosaveEnabled", False),
    ):
        if hasattr(settings, attr):
            try:
                setattr(settings, attr, value)
            except Exception:
                pass


def _attach_edge_webview_hardening(window: Any) -> None:
    """Lock down WebView2 browser features once CoreWebView2 initializes."""
    def _apply_now(*_args: Any) -> None:
        try:
            native = getattr(window, "native", None)
            wv = getattr(native, "webview", None) if native is not None else None
            core = getattr(wv, "CoreWebView2", None) if wv is not None else None
            settings = getattr(core, "Settings", None) if core is not None else None
            _apply_edge_settings_object(settings)
        except Exception:
            pass

    def _on_core_ready(sender: Any, args: Any) -> None:
        try:
            if args is not None and hasattr(args, "IsSuccess") and not args.IsSuccess:
                return
            core = getattr(sender, "CoreWebView2", None)
            settings = getattr(core, "Settings", None) if core is not None else None
            _apply_edge_settings_object(settings)
        except Exception:
            pass

    def _on_before_show(*_args: Any) -> None:
        try:
            native = getattr(window, "native", None)
            wv = getattr(native, "webview", None) if native is not None else None
            if wv is None:
                return
            if hasattr(wv, "CoreWebView2InitializationCompleted"):
                wv.CoreWebView2InitializationCompleted += _on_core_ready
            _apply_now()
        except Exception:
            pass

    events = getattr(window, "events", None)
    if events is not None:
        if hasattr(events, "before_show"):
            events.before_show += _on_before_show
        if hasattr(events, "loaded"):
            events.loaded += _apply_now


def main(argv: list[str] | None = None) -> int:
    """Start the local Flask server and open the desktop UI."""
    parser = argparse.ArgumentParser(description="Launch Firewall Migration Tool desktop app.")
    parser.add_argument("--browser", action="store_true", help="Open in the default web browser instead of a desktop window.")
    args = parser.parse_args(argv)

    _enable_dpi_awareness()
    _set_app_user_model_id()
    _start_native_splash()
    _configure_environment()
    backend_ready, backend_state = _start_backend_async()

    webview = None
    if not args.browser:
        try:
            import webview as _webview

            webview = _webview
        except ImportError:
            webview = None

    backend_ready.wait()
    if "error" in backend_state:
        _close_splash()
        raise backend_state["error"]  # type: ignore[misc]

    server = backend_state["server"]
    server_thread = backend_state.get("server_thread")
    if server_thread is None:
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)  # type: ignore[attr-defined]
        server_thread.start()
    url = str(backend_state["url"])
    cleanup_lock = threading.Lock()
    cleaned_up = False

    def _cleanup_backend() -> None:
        nonlocal cleaned_up
        with cleanup_lock:
            if cleaned_up:
                return
            cleaned_up = True
        try:
            from fwmigrate.web_support.chat_service import chat_store

            chat_store.clear_all()
        except Exception:
            pass
        try:
            server.shutdown()  # type: ignore[attr-defined]
        except Exception:
            pass
        try:
            if hasattr(server, "server_close"):
                server.server_close()  # type: ignore[attr-defined]
        except Exception:
            pass

    try:
        if args.browser or webview is None:
            _close_splash()
            webbrowser.open(url)
            server_thread.join()
            return 0

        webview.settings["ALLOW_DOWNLOADS"] = True
        open_file_store = backend_state.get("open_file_store")
        transfer_store = backend_state.get("transfer_store")
        api = DesktopApi(
            webview,
            open_file_store=open_file_store if isinstance(open_file_store, _DesktopOpenFileStore) else None,
            transfer_store=transfer_store if isinstance(transfer_store, _DesktopTransferStore) else None,
        )
        saved_state = _load_window_state()
        geometry = _compute_window_geometry(webview, saved_state=saved_state)
        window = webview.create_window(
            "Firewall Migration Tool",
            url,
            js_api=api,
            resizable=True,
            text_select=True,
            zoomable=False,
            **geometry,
        )
        api.attach_window(window)
        _attach_edge_webview_hardening(window)
        window_state: dict[str, Any] = {
            "maximized": bool(geometry.get("maximized", False)),
            "width": int(geometry["width"]),
            "height": int(geometry["height"]),
        }
        is_minimized = False

        def _on_maximized(*_args: Any) -> None:
            nonlocal is_minimized
            is_minimized = False
            window_state["maximized"] = True

        def _on_minimized(*_args: Any) -> None:
            nonlocal is_minimized
            is_minimized = True

        def _on_restored(*_args: Any) -> None:
            nonlocal is_minimized
            is_minimized = False
            window_state["maximized"] = False

        def _on_resized(*args: Any) -> None:
            if window_state["maximized"] or is_minimized:
                return
            if len(args) >= 2 and isinstance(args[0], (int, float)) and isinstance(args[1], (int, float)):
                w, h = int(args[0]), int(args[1])
            else:
                w = int(getattr(window, "width", 0) or 0)
                h = int(getattr(window, "height", 0) or 0)
            if w >= 400 and h >= 300:
                window_state["width"] = w
                window_state["height"] = h

        def _on_closing(*_args: Any) -> None:
            _save_window_state(window_state)

        def _on_closed(*_args: Any) -> None:
            _save_window_state(window_state)
            _cleanup_backend()

        events = getattr(window, "events", None)
        if events is not None:
            if hasattr(events, "maximized"):
                events.maximized += _on_maximized
            if hasattr(events, "minimized"):
                events.minimized += _on_minimized
            if hasattr(events, "restored"):
                events.restored += _on_restored
            if hasattr(events, "resized"):
                events.resized += _on_resized
            if hasattr(events, "closing"):
                events.closing += _on_closing
            if hasattr(events, "closed"):
                events.closed += _on_closed

        if events is not None and hasattr(events, "shown"):
            events.shown += _close_splash
            webview.start(private_mode=True)
        else:
            webview.start(func=_close_splash, private_mode=True)
        return 0
    finally:
        _close_splash()
        _cleanup_backend()


if __name__ == "__main__":
    raise SystemExit(main())
