"""Lazy HTTPS retrieval and single-dataset caching for public CVE Monitor data.

Retrieves only the public manifest and immutable release index on demand.
Never polls in the background, never runs during startup or parsing, and never
sends device metadata or customer configuration externally.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from threading import Event, Lock
from time import monotonic
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from fwmigrate.analysis.maintenance.cve_reference import (
    CVE_MONITOR_BASE_URL,
    CVE_MONITOR_MANIFEST_URL,
    EXPECTED_INDEX_SCHEMA_VERSION,
    MAX_INDEX_BYTES,
    MAX_MANIFEST_BYTES,
    build_release_index_url,
    validate_and_normalize_index,
    validate_manifest,
)

CVE_FRESHNESS_SECONDS = 15 * 60
CVE_HTTP_TIMEOUT_SECONDS = 10.0
_CACHE_FILE_NAME = "cve_monitor_cache.json"
_CACHE_FORMAT_VERSION = 1
_USER_AGENT = "FirewallMigrationTool"

CveFetcher = Callable[[str, float, int], bytes]

_state_lock = Lock()
_persist_lock = Lock()
_persistent_cache_path: Path | None = None
_cached_dataset: dict[str, Any] | None = None
_last_checked_monotonic: float | None = None
_last_checked_wall: str | None = None
_last_error: str | None = None
_in_flight: Event | None = None


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def configure_persistent_cve_cache(storage_dir: str | Path | None) -> None:
    """Configure directory for the single last-known-good public CVE cache."""
    global _persistent_cache_path
    with _persist_lock:
        _persistent_cache_path = Path(storage_dir) / _CACHE_FILE_NAME if storage_dir else None


def clear_cve_cache() -> None:
    """Clear in-memory CVE cache state (primarily for tests)."""
    global _cached_dataset, _last_checked_monotonic, _last_checked_wall, _last_error, _in_flight
    with _state_lock:
        _cached_dataset = None
        _last_checked_monotonic = None
        _last_checked_wall = None
        _last_error = None
        _in_flight = None


def _default_fetch(url: str, timeout: float, max_bytes: int) -> bytes:
    if not url.startswith("https://"):
        raise ValueError("Refusing non-HTTPS CVE Monitor request.")
    headers = {"User-Agent": _USER_AGENT, "Accept": "application/json"}
    if url == CVE_MONITOR_MANIFEST_URL:
        headers["Cache-Control"] = "no-cache"
    req = Request(url, headers=headers, method="GET")
    with urlopen(req, timeout=timeout) as response:  # noqa: S310 - validated HTTPS URL
        data = response.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("CVE Monitor response exceeded maximum allowed size.")
    return data


def _read_json_bytes(raw: bytes) -> object:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("CVE Monitor response was not valid UTF-8 JSON.") from exc


def _load_persistent_cache() -> dict[str, Any] | None:
    with _persist_lock:
        path = _persistent_cache_path
    if path is None or not path.is_file():
        return None
    try:
        if path.stat().st_size > MAX_INDEX_BYTES + MAX_MANIFEST_BYTES:
            return None
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict) or payload.get("cacheVersion") != _CACHE_FORMAT_VERSION:
        return None
    release = payload.get("release")
    if not isinstance(release, str):
        return None
    try:
        dataset = validate_and_normalize_index(payload.get("dataset"), release)
    except ValueError:
        return None
    return dataset


def _save_persistent_cache(dataset: dict[str, Any]) -> None:
    with _persist_lock:
        path = _persistent_cache_path
        if path is None:
            return
        envelope = {
            "cacheVersion": _CACHE_FORMAT_VERSION,
            "release": dataset["release"],
            "savedAt": _utc_now_iso(),
            "dataset": dataset,
        }
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            encoded = json.dumps(envelope, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            fd, tmp_name = tempfile.mkstemp(prefix=".cve-cache-", suffix=".tmp", dir=str(path.parent))
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(encoded)
                os.replace(tmp_name, path)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
        except OSError:
            # Persistent cache failure must never break advisory viewing.
            return


def _build_response(
    dataset: dict[str, Any] | None,
    *,
    status: str,
    checked_at: str | None,
    error: str | None = None,
) -> dict[str, Any]:
    if dataset is None:
        return {
            "status": "unavailable",
            "release": None,
            "schemaVersion": EXPECTED_INDEX_SCHEMA_VERSION,
            "generatedAt": None,
            "coverageStart": None,
            "checkedAt": checked_at,
            "monitorUrl": f"{CVE_MONITOR_BASE_URL}/",
            "stale": False,
            "error": error or "CVE advisory data is unavailable.",
            "records": [],
        }
    return {
        "status": status,
        "release": dataset["release"],
        "schemaVersion": dataset["schemaVersion"],
        "generatedAt": dataset.get("generatedAt"),
        "coverageStart": dataset.get("coverageStart"),
        "checkedAt": checked_at,
        "monitorUrl": f"{CVE_MONITOR_BASE_URL}/",
        "stale": status == "stale",
        "error": error,
        "records": dataset["records"],
    }


def get_cve_reference_dataset(
    *,
    force_refresh: bool = False,
    fetcher: CveFetcher | None = None,
    timeout: float = CVE_HTTP_TIMEOUT_SECONDS,
    freshness_seconds: float = CVE_FRESHNESS_SECONDS,
) -> dict[str, Any]:
    """Return the validated public CVE reference dataset, refreshing lazily."""
    global _cached_dataset, _last_checked_monotonic, _last_checked_wall, _last_error, _in_flight

    active_fetcher = fetcher or _default_fetch
    wait_event: Event | None = None
    owns_fetch = False

    while True:
        with _state_lock:
            if _cached_dataset is None:
                loaded = _load_persistent_cache()
                if loaded is not None:
                    _cached_dataset = loaded
            now_mono = monotonic()
            is_fresh = (
                _cached_dataset is not None
                and _last_checked_monotonic is not None
                and (now_mono - _last_checked_monotonic) < freshness_seconds
            )
            if not force_refresh and is_fresh:
                return _build_response(
                    _cached_dataset,
                    status="stale" if _last_error else "cached",
                    checked_at=_last_checked_wall,
                    error=_last_error,
                )
            if _in_flight is not None:
                wait_event = _in_flight
            else:
                _in_flight = Event()
                owns_fetch = True
                current_dataset = _cached_dataset
                break
        if wait_event is not None:
            wait_event.wait(timeout=timeout + 2.0)
            wait_event = None
            with _state_lock:
                if _in_flight is None:
                    return _build_response(
                        _cached_dataset,
                        status="stale" if _last_error and _cached_dataset else ("cached" if _cached_dataset else "unavailable"),
                        checked_at=_last_checked_wall,
                        error=_last_error,
                    )

    checked_wall = _utc_now_iso()
    new_dataset: dict[str, Any] | None = None
    fetch_error: str | None = None
    status = "unavailable"

    try:
        for attempt in range(2):
            manifest_raw = active_fetcher(CVE_MONITOR_MANIFEST_URL, timeout, MAX_MANIFEST_BYTES)
            manifest = validate_manifest(_read_json_bytes(manifest_raw))
            target_release = manifest["release"]
            if current_dataset is not None and current_dataset.get("release") == target_release:
                new_dataset = current_dataset
                status = "cached"
                break
            try:
                index_raw = active_fetcher(build_release_index_url(target_release), timeout, MAX_INDEX_BYTES)
            except HTTPError as exc:
                # The API only retains the current release; publication can race this read.
                if attempt == 0 and exc.code in (404, 410):
                    continue
                raise
            new_dataset = validate_and_normalize_index(_read_json_bytes(index_raw), target_release)
            _save_persistent_cache(new_dataset)
            status = "fresh"
            break
    except (HTTPError, URLError, TimeoutError, OSError):
        fetch_error = "Unable to retrieve CVE advisory data from CVE Monitor."
    except ValueError as exc:
        fetch_error = str(exc) or "CVE Monitor returned invalid advisory data."
    finally:
        if owns_fetch:
            with _state_lock:
                _last_checked_monotonic = monotonic()
                _last_checked_wall = checked_wall
                if new_dataset is not None:
                    _cached_dataset = new_dataset
                    _last_error = None
                else:
                    _last_error = fetch_error
                    if _cached_dataset is not None:
                        status = "stale"
                    else:
                        status = "unavailable"
                final_dataset = _cached_dataset
                final_error = _last_error
                event = _in_flight
                _in_flight = None
                if event is not None:
                    event.set()

    return _build_response(
        final_dataset,
        status=status,
        checked_at=checked_wall,
        error=final_error,
    )


__all__ = [
    "CVE_FRESHNESS_SECONDS",
    "CVE_HTTP_TIMEOUT_SECONDS",
    "clear_cve_cache",
    "configure_persistent_cve_cache",
    "get_cve_reference_dataset",
]
