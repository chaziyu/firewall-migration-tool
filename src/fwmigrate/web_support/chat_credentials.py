"""Windows current-user DPAPI persistence for explicitly remembered chat credentials."""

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


def save(provider: str, key: str | None, identity: str) -> None:
    """Store only remembered credentials, preserving the other provider."""
    if provider not in {"gemini", "ctc"}:
        raise ValueError("Unknown provider")
    with _lock:
        state = load()
        if key:
            state[provider] = {"key": key, "identity": identity}
            state["selected"] = provider
        else:
            state.pop(provider, None)
            state["selected"] = provider
        _write(state)


def save_provisioning(metadata: dict, key: str, identity: str) -> None:
    """Commit the complete profile and credential in one DPAPI-protected record."""
    with _lock:
        state = load()
        state["ctc_config"] = metadata
        state["ctc_revision"] = uuid.uuid4().hex
        state["ctc"] = {"key": key, "identity": identity}
        state["selected"] = "ctc"
        _write(state)


def remove_provisioning() -> None:
    with _lock:
        state = load()
        state.pop("ctc_config", None)
        state.pop("ctc", None)
        state["ctc_revision"] = uuid.uuid4().hex
        state["selected"] = "gemini"
        _write(state)


def select(provider: str) -> None:
    if provider not in {"gemini", "ctc"}:
        raise ValueError("Unknown provider")
    with _lock:
        state = load()
        state["selected"] = provider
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
    finally:
        tmp.unlink(missing_ok=True)
