"""Runtime memory and TTL configuration for analysis and source caches."""

from __future__ import annotations

import os
import sys
from typing import Any

from fwmigrate.storage.lifecycle import SESSION_IDLE_TTL_SECONDS

DEFAULT_CACHE_TTL_SECONDS = int(SESSION_IDLE_TTL_SECONDS)
DEFAULT_PUBLIC_CACHE_MAX_ENTRIES = 16
DEFAULT_LOCAL_CACHE_MAX_ENTRIES = 4
DEFAULT_PUBLIC_CACHE_MAX_BYTES = 512 * 1024 * 1024
DEFAULT_LOCAL_CACHE_MAX_BYTES = 350 * 1024 * 1024
DEFAULT_CACHE_MAX_ESTIMATE_OBJECTS = 1_000_000
DEFAULT_PUBLIC_CACHE_MAX_ESTIMATE_OBJECTS = DEFAULT_CACHE_MAX_ESTIMATE_OBJECTS
DEFAULT_LOCAL_CACHE_MAX_ESTIMATE_OBJECTS = DEFAULT_CACHE_MAX_ESTIMATE_OBJECTS
DEFAULT_PUBLIC_SOURCE_MAX_BYTES = 128 * 1024 * 1024
DEFAULT_LOCAL_SOURCE_MAX_BYTES = 64 * 1024 * 1024
DEFAULT_SOURCE_SESSION_MAX_ENTRIES = 1024
DEFAULT_PUBLIC_MAX_CONCURRENT_LOADS = 2
DEFAULT_LOCAL_MAX_CONCURRENT_LOADS = 4


def default_cache_max_entries(web_mode: str = "public") -> int:
    """Return a bounded entry cap tailored to hosted vs. local/desktop memory budgets."""
    is_desktop = bool(getattr(sys, "frozen", False) or web_mode == "local")
    return DEFAULT_LOCAL_CACHE_MAX_ENTRIES if is_desktop else DEFAULT_PUBLIC_CACHE_MAX_ENTRIES


def default_cache_max_bytes(web_mode: str = "public") -> int:
    """Return the approximate-analysis memory budget for this runtime."""
    is_desktop = bool(getattr(sys, "frozen", False) or web_mode == "local")
    return DEFAULT_LOCAL_CACHE_MAX_BYTES if is_desktop else DEFAULT_PUBLIC_CACHE_MAX_BYTES


def default_cache_max_estimate_objects(web_mode: str = "public") -> int:
    """Return the object-graph traversal cap for analysis size estimation."""
    is_desktop = bool(getattr(sys, "frozen", False) or web_mode == "local")
    return (
        DEFAULT_LOCAL_CACHE_MAX_ESTIMATE_OBJECTS
        if is_desktop
        else DEFAULT_PUBLIC_CACHE_MAX_ESTIMATE_OBJECTS
    )


def default_source_max_bytes(web_mode: str = "public") -> int:
    """Return the retained sealed-source memory budget for this runtime."""
    is_desktop = bool(getattr(sys, "frozen", False) or web_mode == "local")
    return DEFAULT_LOCAL_SOURCE_MAX_BYTES if is_desktop else DEFAULT_PUBLIC_SOURCE_MAX_BYTES


def default_max_concurrent_loads(web_mode: str = "public") -> int:
    """Return the concurrency cap for simultaneous uncached source analyses."""
    is_desktop = bool(getattr(sys, "frozen", False) or web_mode == "local")
    return DEFAULT_LOCAL_MAX_CONCURRENT_LOADS if is_desktop else DEFAULT_PUBLIC_MAX_CONCURRENT_LOADS


def cache_settings_from_app(app: Any) -> tuple[int, float]:
    """Read resolved bounded cache limits from Flask app config (with fallback for bare stubs)."""
    if "ANALYSIS_CACHE_MAX_ENTRIES" in app.config and "ANALYSIS_CACHE_TTL_SECONDS" in app.config:
        return int(app.config["ANALYSIS_CACHE_MAX_ENTRIES"]), float(app.config["ANALYSIS_CACHE_TTL_SECONDS"])
    web_mode = str(app.config.get("WEB_MODE", "public"))
    default_max = default_cache_max_entries(web_mode)
    raw_max = app.config.get(
        "ANALYSIS_CACHE_MAX_ENTRIES",
        os.environ.get("FWMIGRATE_ANALYSIS_CACHE_MAX_ENTRIES", default_max),
    )
    raw_ttl = app.config.get(
        "ANALYSIS_CACHE_TTL_SECONDS",
        os.environ.get("FWMIGRATE_ANALYSIS_CACHE_TTL_SECONDS", DEFAULT_CACHE_TTL_SECONDS),
    )
    return int(raw_max), float(raw_ttl)


def cache_byte_limits_from_app(app: Any) -> tuple[int, int]:
    """Read resolved memory budgets for analyses and sealed source bytes from app config."""
    if "ANALYSIS_CACHE_MAX_BYTES" in app.config and "SEALED_SOURCE_MAX_BYTES" in app.config:
        return int(app.config["ANALYSIS_CACHE_MAX_BYTES"]), int(app.config["SEALED_SOURCE_MAX_BYTES"])
    web_mode = str(app.config.get("WEB_MODE", "public"))
    analysis_default = default_cache_max_bytes(web_mode)
    source_default = default_source_max_bytes(web_mode)
    raw_analysis = app.config.get(
        "ANALYSIS_CACHE_MAX_BYTES",
        os.environ.get("FWMIGRATE_ANALYSIS_CACHE_MAX_BYTES", analysis_default),
    )
    raw_source = app.config.get(
        "SEALED_SOURCE_MAX_BYTES",
        os.environ.get("FWMIGRATE_SEALED_SOURCE_MAX_BYTES", source_default),
    )
    return int(raw_analysis), int(raw_source)


def cache_concurrency_limit_from_app(app: Any) -> int:
    """Read resolved max concurrent uncached source analyses from app config."""
    if "ANALYSIS_CACHE_MAX_CONCURRENT_LOADS" in app.config:
        return max(1, int(app.config["ANALYSIS_CACHE_MAX_CONCURRENT_LOADS"]))
    web_mode = str(app.config.get("WEB_MODE", "public"))
    default_limit = default_max_concurrent_loads(web_mode)
    raw_limit = app.config.get(
        "ANALYSIS_CACHE_MAX_CONCURRENT_LOADS",
        os.environ.get("FWMIGRATE_ANALYSIS_CACHE_MAX_CONCURRENT_LOADS", default_limit),
    )
    return max(1, int(raw_limit))


def cache_estimate_object_limit_from_app(app: Any) -> int:
    """Read resolved object traversal limit for cache size estimation from app config."""
    if "ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS" in app.config:
        return max(1, int(app.config["ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS"]))
    web_mode = str(app.config.get("WEB_MODE", "public"))
    default_limit = default_cache_max_estimate_objects(web_mode)
    raw_limit = app.config.get(
        "ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS",
        os.environ.get("FWMIGRATE_ANALYSIS_CACHE_MAX_ESTIMATE_OBJECTS", default_limit),
    )
    return max(1, int(raw_limit))
