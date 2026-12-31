"""Pure runtime resource configuration resolver (no Flask, env, or platform detection)."""

from __future__ import annotations

from typing import Any, Mapping

from fwmigrate.collection.source_limits import (
    DEFAULT_CONFIG_MIB,
    DEFAULT_MAX_CONCURRENT_TSF_JOBS,
    DEFAULT_TSF_EXTRACT_BYTES,
    DEFAULT_TSF_FILE_BYTES,
    DEFAULT_TSF_MIB,
    MIB,
    REQUEST_OVERHEAD_BYTES,
    SNAPSHOT_MAX_BYTES,
    local_request_body_limit,
)

from fwmigrate.storage.lifecycle import SESSION_IDLE_TTL_SECONDS

DEFAULT_ANALYSIS_CACHE_TTL_SECONDS = int(SESSION_IDLE_TTL_SECONDS)
DEFAULT_ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS = 1_000_000

VALID_STORAGE_MODES = frozenset({"filesystem", "memfs"})
VALID_EXECUTION_MODES = frozenset({"threaded", "inline"})
VALID_NATIVE_TARGETS = frozenset({"native", "wasm"})
SUPPORTED_EXPORT_FORMATS = ("text", "excel", "word", "pdf")

SHARED_RUNTIME_DEFAULTS: dict[str, Any] = {
    "STORAGE_MODE": "filesystem",
    "WORKSPACE_ROOT": None,
    "FMC_STAGING_DIR": None,
    "ARTIFACT_TEMP_DIR": None,
    "TSF_SESSIONS_DIR": None,
    "EXECUTION_MODE": "threaded",
    "PARALLEL_PROCESSING": True,
    "NATIVE_TARGET": "native",
    "LIVE_DEVICE_ACCESS_ENABLED": False,
    "EXPOSURE_PROBE_ENABLED": False,
    "DESKTOP_FILE_TRANSFER_ENABLED": False,
    "UPDATE_ENABLED": False,
    "CHAT_BACKEND_ENABLED": False,
    "API_RATE_LIMIT_PER_MINUTE": 30,
    "MAX_CONCURRENT_REQUESTS": 2,
    "MAX_CONCURRENT_EXPORTS": 2,
    "MAX_UPLOAD_MB": DEFAULT_CONFIG_MIB,
    "MAX_SOURCE_BYTES": SNAPSHOT_MAX_BYTES,
    "MAX_CONTENT_LENGTH": 2 * SNAPSHOT_MAX_BYTES + REQUEST_OVERHEAD_BYTES,
    "TSF_MAX_ZIP_MB": DEFAULT_TSF_MIB,
    "TSF_SESSION_TTL_HOURS": 6,
    "MAX_CONCURRENT_TSF_JOBS": DEFAULT_MAX_CONCURRENT_TSF_JOBS,
    "TSF_THREADED_EXECUTION": True,
    "TSF_EXPORT_FORMATS": SUPPORTED_EXPORT_FORMATS,
    "TSF_MAX_EXTRACT_BYTES": DEFAULT_TSF_EXTRACT_BYTES,
    "TSF_MAX_SINGLE_FILE_BYTES": DEFAULT_TSF_FILE_BYTES,
    "TSF_MAX_SCAN_BYTES": None,
    "TSF_MAX_MEMBERS": None,
    "TSF_MAX_METADATA_BYTES": None,
    "TSF_STRICT_TOTAL_LIMIT": False,
    "TSF_RETAINED_BYTES_BUDGET": None,
    "TSF_MAX_ACTIVE_SESSIONS": None,
    "ANALYSIS_CACHE_MAX_ENTRIES": 4,
    "ANALYSIS_CACHE_MAX_BYTES": 350 * MIB,
    "SEALED_SOURCE_MAX_BYTES": 64 * MIB,
    "ANALYSIS_CACHE_TTL_SECONDS": DEFAULT_ANALYSIS_CACHE_TTL_SECONDS,
    "ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS": DEFAULT_ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS,
    "ANALYSIS_CACHE_MAX_CONCURRENT_LOADS": 4,
}

_POSITIVE_INT_KEYS = (
    "API_RATE_LIMIT_PER_MINUTE",
    "MAX_CONCURRENT_REQUESTS",
    "MAX_CONCURRENT_EXPORTS",
    "MAX_UPLOAD_MB",
    "MAX_SOURCE_BYTES",
    "MAX_CONTENT_LENGTH",
    "TSF_MAX_ZIP_MB",
    "TSF_SESSION_TTL_HOURS",
    "MAX_CONCURRENT_TSF_JOBS",
    "TSF_MAX_EXTRACT_BYTES",
    "TSF_MAX_SINGLE_FILE_BYTES",
    "ANALYSIS_CACHE_MAX_ENTRIES",
    "ANALYSIS_CACHE_MAX_BYTES",
    "SEALED_SOURCE_MAX_BYTES",
    "ANALYSIS_CACHE_TTL_SECONDS",
    "ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS",
    "ANALYSIS_CACHE_MAX_CONCURRENT_LOADS",
)

_OPTIONAL_POSITIVE_INT_KEYS = (
    "TSF_MAX_SCAN_BYTES",
    "TSF_MAX_MEMBERS",
    "TSF_MAX_METADATA_BYTES",
    "TSF_RETAINED_BYTES_BUDGET",
    "TSF_MAX_ACTIVE_SESSIONS",
)

_BOOL_KEYS = (
    "PARALLEL_PROCESSING",
    "LIVE_DEVICE_ACCESS_ENABLED",
    "EXPOSURE_PROBE_ENABLED",
    "DESKTOP_FILE_TRANSFER_ENABLED",
    "UPDATE_ENABLED",
    "CHAT_BACKEND_ENABLED",
    "TSF_THREADED_EXECUTION",
    "TSF_STRICT_TOTAL_LIMIT",
)


def _as_int(name: str, value: Any, *, min_value: int = 1, allow_none: bool = False) -> int | None:
    if value is None:
        if allow_none:
            return None
        raise ValueError(f"{name} must be an integer >= {min_value}")
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, not bool")
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            raise ValueError(f"{name} must be an integer >= {min_value}")
        try:
            parsed = int(stripped)
        except ValueError as exc:
            raise ValueError(f"{name} must be an integer") from exc
    elif isinstance(value, int):
        parsed = value
    else:
        raise ValueError(f"{name} must be an integer")
    if parsed < min_value:
        if min_value == 1:
            raise ValueError(f"{name} must be a positive integer")
        raise ValueError(f"{name} must be >= {min_value}")
    return parsed


def _as_bool(name: str, value: Any) -> bool:
    if isinstance(value, bool):
        return value
    raise ValueError(f"{name} must be a boolean")


def _as_export_formats(value: Any) -> list[str]:
    if not isinstance(value, (list, tuple)):
        raise ValueError("TSF_EXPORT_FORMATS must be a list or tuple of format names")
    formats = [str(item).strip().lower() for item in value if str(item).strip()]
    if not formats:
        raise ValueError("TSF_EXPORT_FORMATS must not be empty")
    return formats


def derive_tsf_extraction_limits(config: Mapping[str, Any]) -> dict[str, Any]:
    """Derive extractor keyword arguments strictly from canonical validated TSF keys."""
    limits: dict[str, Any] = {
        "max_extract_bytes": int(config["TSF_MAX_EXTRACT_BYTES"]),
        "max_single_bytes": int(config["TSF_MAX_SINGLE_FILE_BYTES"]),
        "strict_total_limit": bool(config["TSF_STRICT_TOTAL_LIMIT"]),
    }
    if config.get("TSF_MAX_SCAN_BYTES") is not None:
        limits["max_scan_bytes"] = int(config["TSF_MAX_SCAN_BYTES"])
    if config.get("TSF_MAX_MEMBERS") is not None:
        limits["max_members"] = int(config["TSF_MAX_MEMBERS"])
    if config.get("TSF_MAX_METADATA_BYTES") is not None:
        limits["max_metadata_bytes"] = int(config["TSF_MAX_METADATA_BYTES"])
    return limits


def resolve_runtime_config(
    defaults: Mapping[str, Any],
    overrides: Mapping[str, Any] | None = None,
    *,
    hard_limits: Mapping[str, int | bool] | None = None,
) -> dict[str, Any]:
    """Resolve, validate, clamp, and derive runtime resource configuration once."""
    config: dict[str, Any] = {**SHARED_RUNTIME_DEFAULTS, **defaults}
    if overrides:
        for key, value in overrides.items():
            # Preserve an explicit default when Flask/caller passes None for MAX_CONTENT_LENGTH.
            if key == "MAX_CONTENT_LENGTH" and value is None:
                continue
            config[key] = value

    storage_mode = str(config["STORAGE_MODE"]).strip().lower()
    if storage_mode not in VALID_STORAGE_MODES:
        raise ValueError(f"STORAGE_MODE must be one of: {', '.join(sorted(VALID_STORAGE_MODES))}")
    config["STORAGE_MODE"] = storage_mode

    execution_mode = str(config["EXECUTION_MODE"]).strip().lower()
    if execution_mode not in VALID_EXECUTION_MODES:
        raise ValueError(f"EXECUTION_MODE must be one of: {', '.join(sorted(VALID_EXECUTION_MODES))}")
    config["EXECUTION_MODE"] = execution_mode

    native_target = str(config["NATIVE_TARGET"]).strip().lower()
    if native_target not in VALID_NATIVE_TARGETS:
        raise ValueError(f"NATIVE_TARGET must be one of: {', '.join(sorted(VALID_NATIVE_TARGETS))}")
    config["NATIVE_TARGET"] = native_target

    for key in _BOOL_KEYS:
        config[key] = _as_bool(key, config[key])

    if native_target == "wasm" and (execution_mode != "inline" or config["PARALLEL_PROCESSING"]):
        raise ValueError("WASM runtime requires EXECUTION_MODE='inline' and PARALLEL_PROCESSING=False")
    if native_target == "wasm" and any(
        config[k] for k in (
            "LIVE_DEVICE_ACCESS_ENABLED",
            "EXPOSURE_PROBE_ENABLED",
            "DESKTOP_FILE_TRANSFER_ENABLED",
            "UPDATE_ENABLED",
            "CHAT_BACKEND_ENABLED",
        )
    ):
        raise ValueError("WASM runtime cannot enable privileged local or desktop capabilities")

    for key in _POSITIVE_INT_KEYS:
        config[key] = _as_int(key, config[key], min_value=1, allow_none=False)

    for key in _OPTIONAL_POSITIVE_INT_KEYS:
        config[key] = _as_int(key, config[key], min_value=1, allow_none=True)

    config["TSF_EXPORT_FORMATS"] = _as_export_formats(config["TSF_EXPORT_FORMATS"])

    if hard_limits:
        for key, limit in hard_limits.items():
            if isinstance(limit, bool):
                config[key] = limit
            elif isinstance(limit, str):
                config[key] = limit
            else:
                current = config.get(key)
                if current is None:
                    config[key] = int(limit)
                else:
                    config[key] = min(int(current), int(limit))

    # Derive legacy TSF_THREADED_EXECUTION flag once from canonical EXECUTION_MODE.
    config["TSF_THREADED_EXECUTION"] = config["EXECUTION_MODE"] == "threaded"

    # Always derive TSF_EXTRACTION_LIMITS from canonical validated keys so a
    # directly supplied dictionary can never loosen or bypass configured limits.
    config["TSF_EXTRACTION_LIMITS"] = derive_tsf_extraction_limits(config)

    # Derive owned subdirectory paths from WORKSPACE_ROOT when explicitly set,
    # keeping None when using system defaults so existing OS paths stay intact.
    workspace_root = config.get("WORKSPACE_ROOT")
    if workspace_root is not None:
        from pathlib import Path

        root_str = str(workspace_root).strip()
        if not root_str:
            raise ValueError("WORKSPACE_ROOT must not be empty")
        root = Path(root_str)
        config["WORKSPACE_ROOT"] = root_str
        if not config.get("TSF_SESSIONS_DIR"):
            config["TSF_SESSIONS_DIR"] = str(root / "tsf")
        if not config.get("FMC_STAGING_DIR"):
            config["FMC_STAGING_DIR"] = str(root / "fmc")
        if not config.get("ARTIFACT_TEMP_DIR"):
            config["ARTIFACT_TEMP_DIR"] = str(root / "artifacts")

    # Ensure generic transport limit is always populated and valid.
    if config.get("MAX_CONTENT_LENGTH") is None:
        config["MAX_CONTENT_LENGTH"] = local_request_body_limit(config["MAX_SOURCE_BYTES"])

    return config


__all__ = [
    "DEFAULT_ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS",
    "DEFAULT_ANALYSIS_CACHE_TTL_SECONDS",
    "SHARED_RUNTIME_DEFAULTS",
    "SUPPORTED_EXPORT_FORMATS",
    "VALID_EXECUTION_MODES",
    "VALID_NATIVE_TARGETS",
    "VALID_STORAGE_MODES",
    "derive_tsf_extraction_limits",
    "resolve_runtime_config",
]
