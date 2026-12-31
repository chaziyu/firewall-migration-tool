"""Startup profile selection and environment overrides for native, public, and browser runtimes."""

from __future__ import annotations

import os
import sys
from typing import Any, Mapping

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
    SNAPSHOT_MAX_BYTES,
    local_request_body_limit,
)
from fwmigrate.infrastructure.cache.settings import (
    DEFAULT_CACHE_TTL_SECONDS,
    DEFAULT_LOCAL_CACHE_MAX_BYTES,
    DEFAULT_LOCAL_CACHE_MAX_ENTRIES,
    DEFAULT_LOCAL_CACHE_MAX_ESTIMATE_OBJECTS,
    DEFAULT_LOCAL_MAX_CONCURRENT_LOADS,
    DEFAULT_LOCAL_SOURCE_MAX_BYTES,
    DEFAULT_PUBLIC_CACHE_MAX_BYTES,
    DEFAULT_PUBLIC_CACHE_MAX_ENTRIES,
    DEFAULT_PUBLIC_CACHE_MAX_ESTIMATE_OBJECTS,
    DEFAULT_PUBLIC_MAX_CONCURRENT_LOADS,
    DEFAULT_PUBLIC_SOURCE_MAX_BYTES,
)
from fwmigrate.runtime_config import SUPPORTED_EXPORT_FORMATS, resolve_runtime_config

BROWSER_REQUEST_BYTES = 64 * MIB
BROWSER_CACHE_MAX_ENTRIES = 4
BROWSER_CACHE_MAX_BYTES = 128 * MIB
BROWSER_SEALED_SOURCE_MAX_BYTES = 32 * MIB
BROWSER_MAX_ACTIVE_TSF_SESSIONS = 2

BROWSER_HARD_LIMITS: dict[str, int | bool | str] = {
    "EXECUTION_MODE": "inline",
    "PARALLEL_PROCESSING": False,
    "NATIVE_TARGET": "wasm",
    "LIVE_DEVICE_ACCESS_ENABLED": False,
    "EXPOSURE_PROBE_ENABLED": False,
    "DESKTOP_FILE_TRANSFER_ENABLED": False,
    "UPDATE_ENABLED": False,
    "CHAT_BACKEND_ENABLED": False,
    "MAX_CONCURRENT_TSF_JOBS": 1,
    "TSF_THREADED_EXECUTION": False,
    "TSF_MAX_EXTRACT_BYTES": BROWSER_TSF_EXTRACT_BYTES,
    "TSF_MAX_SINGLE_FILE_BYTES": BROWSER_TSF_FILE_BYTES,
    "TSF_MAX_SCAN_BYTES": BROWSER_TSF_SCAN_BYTES,
    "TSF_MAX_MEMBERS": BROWSER_TSF_MAX_MEMBERS,
    "TSF_MAX_METADATA_BYTES": BROWSER_TSF_METADATA_BYTES,
    "TSF_STRICT_TOTAL_LIMIT": True,
    "TSF_RETAINED_BYTES_BUDGET": BROWSER_TSF_EXTRACT_BYTES,
    "TSF_MAX_ACTIVE_SESSIONS": BROWSER_MAX_ACTIVE_TSF_SESSIONS,
}

_RESOURCE_KEYS = (
    "STORAGE_MODE",
    "WORKSPACE_ROOT",
    "FMC_STAGING_DIR",
    "ARTIFACT_TEMP_DIR",
    "TSF_SESSIONS_DIR",
    "EXECUTION_MODE",
    "PARALLEL_PROCESSING",
    "NATIVE_TARGET",
    "LIVE_DEVICE_ACCESS_ENABLED",
    "EXPOSURE_PROBE_ENABLED",
    "DESKTOP_FILE_TRANSFER_ENABLED",
    "UPDATE_ENABLED",
    "CHAT_BACKEND_ENABLED",
    "API_RATE_LIMIT_PER_MINUTE",
    "MAX_CONCURRENT_REQUESTS",
    "MAX_CONCURRENT_EXPORTS",
    "MAX_UPLOAD_MB",
    "MAX_SOURCE_BYTES",
    "MAX_CONTENT_LENGTH",
    "TSF_MAX_ZIP_MB",
    "TSF_SESSION_TTL_HOURS",
    "MAX_CONCURRENT_TSF_JOBS",
    "TSF_THREADED_EXECUTION",
    "TSF_EXPORT_FORMATS",
    "TSF_MAX_EXTRACT_BYTES",
    "TSF_MAX_SINGLE_FILE_BYTES",
    "TSF_MAX_SCAN_BYTES",
    "TSF_MAX_MEMBERS",
    "TSF_MAX_METADATA_BYTES",
    "TSF_STRICT_TOTAL_LIMIT",
    "TSF_RETAINED_BYTES_BUDGET",
    "TSF_MAX_ACTIVE_SESSIONS",
    "TSF_EXTRACTION_LIMITS",
    "ANALYSIS_CACHE_MAX_ENTRIES",
    "ANALYSIS_CACHE_MAX_BYTES",
    "SEALED_SOURCE_MAX_BYTES",
    "ANALYSIS_CACHE_TTL_SECONDS",
    "ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS",
    "ANALYSIS_CACHE_MAX_CONCURRENT_LOADS",
)

_NATIVE_ENV_KEYS: tuple[tuple[str, str], ...] = (
    ("API_RATE_LIMIT_PER_MINUTE", "FWMIGRATE_API_RATE_LIMIT_PER_MINUTE"),
    ("MAX_CONCURRENT_REQUESTS", "FWMIGRATE_MAX_CONCURRENT_REQUESTS"),
    ("MAX_CONCURRENT_EXPORTS", "FWMIGRATE_MAX_CONCURRENT_EXPORTS"),
    ("MAX_UPLOAD_MB", "FWMIGRATE_MAX_UPLOAD_MB"),
    ("TSF_MAX_ZIP_MB", "FWMIGRATE_TSF_MAX_ZIP_MB"),
    ("TSF_SESSION_TTL_HOURS", "FWMIGRATE_TSF_SESSION_TTL_HOURS"),
    ("MAX_CONCURRENT_TSF_JOBS", "FWMIGRATE_MAX_CONCURRENT_TSF_JOBS"),
    ("ANALYSIS_CACHE_MAX_ENTRIES", "FWMIGRATE_ANALYSIS_CACHE_MAX_ENTRIES"),
    ("ANALYSIS_CACHE_TTL_SECONDS", "FWMIGRATE_ANALYSIS_CACHE_TTL_SECONDS"),
    ("ANALYSIS_CACHE_MAX_BYTES", "FWMIGRATE_ANALYSIS_CACHE_MAX_BYTES"),
    ("SEALED_SOURCE_MAX_BYTES", "FWMIGRATE_SEALED_SOURCE_MAX_BYTES"),
    ("ANALYSIS_CACHE_MAX_CONCURRENT_LOADS", "FWMIGRATE_ANALYSIS_CACHE_MAX_CONCURRENT_LOADS"),
    ("ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS", "FWMIGRATE_ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS"),
)


def _browser_defaults() -> dict[str, Any]:
    return {
        "STORAGE_MODE": "memfs",
        "EXECUTION_MODE": "inline",
        "PARALLEL_PROCESSING": False,
        "NATIVE_TARGET": "wasm",
        "LIVE_DEVICE_ACCESS_ENABLED": False,
        "EXPOSURE_PROBE_ENABLED": False,
        "DESKTOP_FILE_TRANSFER_ENABLED": False,
        "UPDATE_ENABLED": False,
        "CHAT_BACKEND_ENABLED": False,
        "API_RATE_LIMIT_PER_MINUTE": 300,
        "MAX_CONCURRENT_REQUESTS": 1,
        "MAX_CONCURRENT_EXPORTS": 1,
        "MAX_UPLOAD_MB": DEFAULT_CONFIG_MIB,
        "MAX_SOURCE_BYTES": DEFAULT_CONFIG_MIB * MIB,
        "MAX_CONTENT_LENGTH": BROWSER_REQUEST_BYTES,
        "TSF_MAX_ZIP_MB": DEFAULT_TSF_MIB,
        "TSF_SESSION_TTL_HOURS": 6,
        "MAX_CONCURRENT_TSF_JOBS": 1,
        "TSF_THREADED_EXECUTION": False,
        "TSF_EXPORT_FORMATS": list(SUPPORTED_EXPORT_FORMATS),
        "TSF_MAX_EXTRACT_BYTES": BROWSER_TSF_EXTRACT_BYTES,
        "TSF_MAX_SINGLE_FILE_BYTES": BROWSER_TSF_FILE_BYTES,
        "TSF_MAX_SCAN_BYTES": BROWSER_TSF_SCAN_BYTES,
        "TSF_MAX_MEMBERS": BROWSER_TSF_MAX_MEMBERS,
        "TSF_MAX_METADATA_BYTES": BROWSER_TSF_METADATA_BYTES,
        "TSF_STRICT_TOTAL_LIMIT": True,
        "TSF_RETAINED_BYTES_BUDGET": BROWSER_TSF_EXTRACT_BYTES,
        "TSF_MAX_ACTIVE_SESSIONS": BROWSER_MAX_ACTIVE_TSF_SESSIONS,
        "ANALYSIS_CACHE_MAX_ENTRIES": BROWSER_CACHE_MAX_ENTRIES,
        "ANALYSIS_CACHE_MAX_BYTES": BROWSER_CACHE_MAX_BYTES,
        "SEALED_SOURCE_MAX_BYTES": BROWSER_SEALED_SOURCE_MAX_BYTES,
        "ANALYSIS_CACHE_TTL_SECONDS": DEFAULT_CACHE_TTL_SECONDS,
        "ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS": DEFAULT_LOCAL_CACHE_MAX_ESTIMATE_OBJECTS,
        "ANALYSIS_CACHE_MAX_CONCURRENT_LOADS": 1,
    }


def _native_defaults(web_mode: str, *, is_frozen: bool) -> dict[str, Any]:
    is_local = web_mode == "local"
    is_desktop_cache = bool(is_frozen or is_local)
    return {
        "STORAGE_MODE": "filesystem",
        "EXECUTION_MODE": "threaded",
        "PARALLEL_PROCESSING": True,
        "NATIVE_TARGET": "native",
        "LIVE_DEVICE_ACCESS_ENABLED": is_local,
        "EXPOSURE_PROBE_ENABLED": is_local,
        "DESKTOP_FILE_TRANSFER_ENABLED": False,
        "UPDATE_ENABLED": False,
        "CHAT_BACKEND_ENABLED": is_local,
        "API_RATE_LIMIT_PER_MINUTE": 300 if is_local else 30,
        "MAX_CONCURRENT_REQUESTS": 6 if is_local else 2,
        "MAX_CONCURRENT_EXPORTS": 3 if is_local else 2,
        "MAX_UPLOAD_MB": DEFAULT_CONFIG_MIB if is_local else 50,
        "MAX_SOURCE_BYTES": DEFAULT_CONFIG_MIB * MIB if is_local else SNAPSHOT_MAX_BYTES,
        "MAX_CONTENT_LENGTH": (
            local_request_body_limit(DEFAULT_CONFIG_MIB * MIB)
            if is_local
            else 2 * SNAPSHOT_MAX_BYTES + REQUEST_OVERHEAD_BYTES
        ),
        "TSF_MAX_ZIP_MB": DEFAULT_TSF_MIB if is_local else 100,
        "TSF_SESSION_TTL_HOURS": 6,
        "MAX_CONCURRENT_TSF_JOBS": DEFAULT_MAX_CONCURRENT_TSF_JOBS,
        "TSF_THREADED_EXECUTION": True,
        "TSF_EXPORT_FORMATS": list(SUPPORTED_EXPORT_FORMATS),
        "TSF_MAX_EXTRACT_BYTES": DEFAULT_TSF_EXTRACT_BYTES,
        "TSF_MAX_SINGLE_FILE_BYTES": DEFAULT_TSF_FILE_BYTES,
        "TSF_MAX_SCAN_BYTES": None,
        "TSF_MAX_MEMBERS": None,
        "TSF_MAX_METADATA_BYTES": None,
        "TSF_STRICT_TOTAL_LIMIT": False,
        "TSF_RETAINED_BYTES_BUDGET": None,
        "TSF_MAX_ACTIVE_SESSIONS": None,
        "ANALYSIS_CACHE_MAX_ENTRIES": (
            DEFAULT_LOCAL_CACHE_MAX_ENTRIES if is_desktop_cache else DEFAULT_PUBLIC_CACHE_MAX_ENTRIES
        ),
        "ANALYSIS_CACHE_MAX_BYTES": (
            DEFAULT_LOCAL_CACHE_MAX_BYTES if is_desktop_cache else DEFAULT_PUBLIC_CACHE_MAX_BYTES
        ),
        "SEALED_SOURCE_MAX_BYTES": (
            DEFAULT_LOCAL_SOURCE_MAX_BYTES if is_desktop_cache else DEFAULT_PUBLIC_SOURCE_MAX_BYTES
        ),
        "ANALYSIS_CACHE_TTL_SECONDS": DEFAULT_CACHE_TTL_SECONDS,
        "ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS": (
            DEFAULT_LOCAL_CACHE_MAX_ESTIMATE_OBJECTS
            if is_desktop_cache
            else DEFAULT_PUBLIC_CACHE_MAX_ESTIMATE_OBJECTS
        ),
        "ANALYSIS_CACHE_MAX_CONCURRENT_LOADS": (
            DEFAULT_LOCAL_MAX_CONCURRENT_LOADS if is_desktop_cache else DEFAULT_PUBLIC_MAX_CONCURRENT_LOADS
        ),
    }


def _env_overrides(environ: Mapping[str, str]) -> dict[str, str]:
    overrides: dict[str, str] = {}
    for config_key, env_key in _NATIVE_ENV_KEYS:
        if env_key in environ and environ[env_key] != "":
            overrides[config_key] = environ[env_key]
    return overrides


def resolve_app_runtime_config(
    config: Mapping[str, Any],
    *,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve effective resource configuration for a Flask app once at startup."""
    env = os.environ if environ is None else environ
    web_mode = str(config.get("WEB_MODE", "public"))
    browser_runtime = bool(config.get("BROWSER_RUNTIME", False))
    explicit = {key: config[key] for key in _RESOURCE_KEYS if key in config}

    if browser_runtime:
        # Browser runtime pins its budgets and execution strategy; unrelated
        # environment variables cannot override them, and hard limits always apply.
        pinned = {
            **explicit,
            "EXECUTION_MODE": "inline",
            "PARALLEL_PROCESSING": False,
            "NATIVE_TARGET": "wasm",
            "LIVE_DEVICE_ACCESS_ENABLED": False,
            "EXPOSURE_PROBE_ENABLED": False,
            "DESKTOP_FILE_TRANSFER_ENABLED": False,
            "UPDATE_ENABLED": False,
            "CHAT_BACKEND_ENABLED": False,
        }
        return resolve_runtime_config(
            _browser_defaults(),
            pinned,
            hard_limits=BROWSER_HARD_LIMITS,
        )

    is_local = web_mode == "local"
    defaults = _native_defaults(web_mode, is_frozen=bool(getattr(sys, "frozen", False)))
    env_vals = _env_overrides(env)
    merged: dict[str, Any] = {**env_vals, **explicit}

    if is_local:
        if "MAX_SOURCE_BYTES" not in explicit and "MAX_UPLOAD_MB" in merged:
            merged["MAX_SOURCE_BYTES"] = int(str(merged["MAX_UPLOAD_MB"]).strip()) * MIB
        if "MAX_CONTENT_LENGTH" not in explicit or explicit.get("MAX_CONTENT_LENGTH") is None:
            merged["MAX_CONTENT_LENGTH"] = local_request_body_limit(
                int(str(merged.get("MAX_SOURCE_BYTES", defaults["MAX_SOURCE_BYTES"])).strip())
            )

    return resolve_runtime_config(defaults, merged)


__all__ = [
    "BROWSER_CACHE_MAX_BYTES",
    "BROWSER_CACHE_MAX_ENTRIES",
    "BROWSER_HARD_LIMITS",
    "BROWSER_MAX_ACTIVE_TSF_SESSIONS",
    "BROWSER_REQUEST_BYTES",
    "BROWSER_SEALED_SOURCE_MAX_BYTES",
    "resolve_app_runtime_config",
]
