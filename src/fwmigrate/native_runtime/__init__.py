"""Optional native-extension loading and capability diagnostics."""

from __future__ import annotations

import importlib
import os
import sys
import sysconfig
from pathlib import Path
from types import ModuleType

_FEATURE_ENV = {
    "checkpoint_backup": "FWMIGRATE_NATIVE_CHECKPOINT_BACKUP",
    "fortigate_extraction": "FWMIGRATE_NATIVE_FG_EXTRACTION",
    "palo_alto_extraction": "FWMIGRATE_NATIVE_PAN_EXTRACTION",
    "excel_rows": "FWMIGRATE_NATIVE_EXCEL_ROWS",
    "excel_batch": "FWMIGRATE_NATIVE_EXCEL_BATCH",
    "reference_graph": "FWMIGRATE_NATIVE_REFERENCE_GRAPH",
}
_STATUS: dict[str, dict[str, object]] = {}
_PENDING = set()
_FAILED = set()


def _mode() -> str:
    mode = os.environ.get("FWMIGRATE_NATIVE_MODE", "auto").strip().lower()
    if mode not in {"auto", "off", "required"}:
        raise ValueError("FWMIGRATE_NATIVE_MODE must be auto, off, or required")
    return mode


def _enabled(feature: str | None) -> bool:
    if _mode() == "off":
        return False
    env_name = _FEATURE_ENV.get(feature or "")
    if env_name is None or env_name not in os.environ:
        return True
    value = os.environ[env_name].strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{env_name} must be a boolean value")


def feature_enabled(feature: str) -> bool:
    """Return whether an optional native capability is enabled by configuration."""
    if feature not in _FEATURE_ENV:
        raise ValueError(f"Unknown native feature: {feature}")
    return _enabled(feature)


def configure_wasm_extensions(modules):
    for name in modules:
        _PENDING.add(name)
        _STATUS[name] = {"enabled": True, "available": False, "target": "wasm",
                         "fallback_reason": "pending_package"}


def complete_wasm_package(modules, *, loaded):
    for name in modules:
        _PENDING.discard(name)
        if not loaded:
            _FAILED.add(name)
            _STATUS[name] = {"enabled": True, "available": False, "target": "wasm",
                             "fallback_reason": "package_unavailable"}


class _DeferredExtension:
    """A browser-only reference resolved after asynchronous package installation."""

    def __init__(self, name, feature):
        self.name, self.feature = name, feature
        self._module = None
        self._resolved = False

    def resolve(self):
        if self.name in _PENDING or self.name in _FAILED:
            return None
        if not self._resolved:
            self._module = load_extension(self.name, feature=self.feature)
            self._resolved = True
        return self._module

    def __bool__(self):
        return self.resolve() is not None

    def __getattr__(self, name):
        module = self.resolve()
        if module is None:
            raise AttributeError(name)
        return getattr(module, name)


def extension_reference(module_name, *, feature=None):
    if module_name in _PENDING and _enabled(feature):
        return _DeferredExtension(module_name, feature)
    return load_extension(module_name, feature=feature)


def load_extension(module_name: str, *, feature: str | None = None) -> ModuleType | None:
    """Load one extension, falling back only for disabled or unavailable modules."""
    mode = _mode()
    enabled = _enabled(feature)
    if not enabled:
        _STATUS[module_name] = {"enabled": False, "available": False, "fallback_reason": "disabled"}
        if mode == "required":
            raise ImportError(f"Native extension disabled: {module_name}")
        return None
    if module_name in _PENDING or module_name in _FAILED:
        if mode == 'required':
            raise ImportError(f'WASM package not installed: {module_name}')
        return None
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
            "fallback_reason": type(exc).__name__,
        }
        if mode == "required":
            raise ImportError(f"Required native extension is unavailable: {module_name}") from exc
        return None
    _STATUS[module_name] = {
        "enabled": True,
        "available": True,
        "api_version": getattr(module, "API_VERSION", None),
        "target": "wasm" if sys.platform == "emscripten" else "native",
        "build_info": getattr(module, "BUILD_INFO", None),
    }
    return module


def native_status() -> dict[str, dict[str, object]]:
    """Return import-safe extension status without source configuration data."""
    return {name: dict(value) for name, value in _STATUS.items()}


__all__ = ["feature_enabled", "load_extension", "native_status"]
