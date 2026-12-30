"""Windows current-user DPAPI persistence for Google AI (Gemini) API credentials."""

from __future__ import annotations

import ctypes
import json
import os
import sys
import tempfile
import threading
import uuid
from ctypes import wintypes
from pathlib import Path

_lock = threading.RLock()
_LEGACY_KEYS = ("gemini", "selected", "ctc", "ctc_config", "ctc_revision", "cloudflare", "cf_revision")


def available() -> bool:
    return sys.platform == "win32" and bool(os.environ.get("LOCALAPPDATA"))


def _path() -> Path:
    if not available():
        raise OSError("Windows credential storage unavailable")
    return Path(os.environ["LOCALAPPDATA"]) / "FirewallMigrationTool" / "ai" / "credentials.dat"


class _Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def _crypt(data: bytes, *, decrypt: bool) -> bytes:
    if not available():
        raise OSError("Windows credential storage unavailable")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source = _Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte)))
    target = _Blob()
    fn = crypt32.CryptUnprotectData if decrypt else crypt32.CryptProtectData
    fn.argtypes = [ctypes.POINTER(_Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                   ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_Blob)]
    fn.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    try:
        # CRYPTPROTECT_UI_FORBIDDEN; do not use LOCAL_MACHINE scope.
        if not fn(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
            raise OSError("Windows credential protection failed")
        return ctypes.string_at(target.pbData, target.cbData)
    finally:
        ctypes.memset(buf, 0, len(data))
        if target.pbData:
            ctypes.memset(target.pbData, 0, target.cbData)
            kernel32.LocalFree(target.pbData)


def load() -> dict:
    with _lock:
        try:
            path = _path()
            if path.stat().st_size > 65536:
                return {}
            value = json.loads(_crypt(path.read_bytes(), decrypt=True))
            return value if isinstance(value, dict) else {}
        except (OSError, ValueError):
            return {}


def save_google_ai(*, api_key: str, model: str) -> None:
    """Persist Google AI API key and selected model in one atomic DPAPI record."""
    with _lock:
        state = load()
        for legacy in _LEGACY_KEYS:
            state.pop(legacy, None)
        state["google_ai"] = {
            "api_key": api_key,
            "model": model,
        }
        state["google_revision"] = uuid.uuid4().hex
        _write(state)


def save_model(model: str) -> None:
    """Update the remembered model without replacing the API key."""
    with _lock:
        state = load()
        entry = state.get("google_ai")
        if not isinstance(entry, dict):
            return
        for legacy in _LEGACY_KEYS:
            state.pop(legacy, None)
        entry["model"] = model
        state["google_revision"] = uuid.uuid4().hex
        _write(state)


def remove_google_ai() -> None:
    """Delete persisted Google AI credentials and retire any legacy entries."""
    with _lock:
        state = load()
        for legacy in _LEGACY_KEYS:
            state.pop(legacy, None)
        state.pop("google_ai", None)
        state["google_revision"] = uuid.uuid4().hex
        _write(state)


def _write(state: dict) -> None:
    path = _path()
    if not state:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    encrypted = _crypt(json.dumps(state).encode("utf-8"), decrypt=False)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        tmp = Path(temp.name)
        try:
            temp.write(encrypted)
        except BaseException:
            temp.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
