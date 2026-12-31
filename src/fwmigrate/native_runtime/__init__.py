"""Required native/WASM extension loading and capability diagnostics."""

from __future__ import annotations

import importlib
import sys
import sysconfig
from pathlib import Path
from types import ModuleType

_STATUS: dict[str, dict[str, object]] = {}
_PENDING = set()
_FAILED = set()


def configure_wasm_extensions(modules):
    for name in modules:
        _FAILED.discard(name)
        _PENDING.add(name)
        _STATUS[name] = {
            "enabled": True,
            "available": False,
            "state": "pending",
            "target": "wasm",
            "fallback_reason": "pending_package",
        }


def complete_wasm_package(modules, *, loaded):
    for name in modules:
        _PENDING.discard(name)
        if loaded:
            _FAILED.discard(name)
        else:
            _FAILED.add(name)
            _STATUS[name] = {
                "enabled": True,
                "available": False,
                "state": "failed",
                "target": "wasm",
                "fallback_reason": "package_unavailable",
            }


class _DeferredExtension:
    """A browser-only reference resolved after asynchronous package installation."""

    def __init__(self, name):
        self.name = name
        self._module = None
        self._resolved = False

    def resolve(self):
        if self.name in _PENDING or self.name in _FAILED:
            return None
        if not self._resolved:
            self._module = load_extension(self.name)
            self._resolved = True
        return self._module

    def __bool__(self):
        return self.resolve() is not None

    def __getattr__(self, name):
        module = self.resolve()
        if module is None:
            raise AttributeError(name)
        return getattr(module, name)


def extension_reference(module_name):
    if module_name in _PENDING:
        return _DeferredExtension(module_name)
    return load_extension(module_name)


def load_extension(module_name: str) -> ModuleType:
    """Load a required native/WASM extension, raising ImportError if unavailable."""
    if module_name in _PENDING:
        raise ImportError(f"WASM package not installed: {module_name}")
    if module_name in _FAILED:
        raise ImportError(f"Required WASM package failed to load: {module_name}")
    try:
        if sys.platform == 'emscripten':
            # The app source is mounted under /app; Pyodide installs the verified
            # binary-only wheel into site-packages. Extend the existing package,
            # not sys.path ordering or the domain import names.
            parent_name = module_name.rpartition('.')[0]
            parent = importlib.import_module(parent_name)
            site = Path(sysconfig.get_path('purelib')).joinpath(*parent_name.split('.'))
            if site.is_dir() and str(site) not in parent.__path__:
                parent.__path__.append(str(site))
        module = importlib.import_module(module_name)
    except ImportError as exc:
        _STATUS[module_name] = {
            "enabled": True,
            "available": False,
            "state": "failed",
            "fallback_reason": type(exc).__name__,
        }
        raise ImportError(f"Required native extension is unavailable: {module_name}") from exc
    _STATUS[module_name] = {
        "enabled": True,
        "available": True,
        "state": "loaded",
        "api_version": getattr(module, "API_VERSION", None),
        "target": "wasm" if sys.platform == "emscripten" else "native",
        "build_info": getattr(module, "BUILD_INFO", None),
    }
    return module


def native_status() -> dict[str, dict[str, object]]:
    """Return import-safe extension status without source configuration data."""
    return {name: dict(value) for name, value in _STATUS.items()}


__all__ = ["extension_reference", "load_extension", "native_status"]
