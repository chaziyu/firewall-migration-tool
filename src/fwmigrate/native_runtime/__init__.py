"""Optional native-extension loading and capability diagnostics."""

from __future__ import annotations

import importlib
import os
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


def load_extension(module_name: str, *, feature: str | None = None) -> ModuleType | None:
    """Load one extension, falling back only for disabled or unavailable modules."""
    mode = _mode()
    enabled = _enabled(feature)
    if not enabled:
        _STATUS[module_name] = {"enabled": False, "available": False, "fallback_reason": "disabled"}
        if mode == "required":
            raise ImportError(f"Native extension disabled: {module_name}")
        return None
    try:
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
        "build_info": getattr(module, "BUILD_INFO", None),
    }
    return module


def native_status() -> dict[str, dict[str, object]]:
    """Return import-safe extension status without source configuration data."""
    return {name: dict(value) for name, value in _STATUS.items()}


__all__ = ["feature_enabled", "load_extension", "native_status"]
