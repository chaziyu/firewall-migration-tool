"""Hybrid FortiGate and PAN-OS hardware & firmware lifecycle evaluator.

Combines:
1. Live branch EOS / EOES dates from https://endoflife.date/api/v1/products/fortios/
   and https://endoflife.date/api/v1/products/pan-os/
2. Live latest FortiOS patch per branch from https://support.fortinet.com/rss/firmware.xml
3. Bundled offline snapshots under analysis/maintenance/lifecycle_data/ for hardware EOS,
   Last Supported Firmware, and air-gapped/fallback branch metadata.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from json import dumps as json_dumps, loads as json_loads
from os import environ as _environ
from pathlib import Path
import os
import tempfile
from re import IGNORECASE as _RE_IGNORECASE, compile as _re_compile, sub as _re_sub
from threading import Event, Lock
from dataclasses import dataclass
from time import monotonic
from typing import Any
from urllib.request import Request, urlopen
from xml.etree import ElementTree as ET

from . import catalog_snapshot

_DATA_DIR = Path(__file__).resolve().parent / "lifecycle_data"
_CATALOG_PATH = _DATA_DIR / "fortigate_lifecycle.json"
_PA_CATALOG_PATH = _DATA_DIR / "paloalto_lifecycle.json"
_ASA_CATALOG_PATH = _DATA_DIR / "cisco_asa_lifecycle.json"
_ENDOFLIFE_URL = "https://endoflife.date/api/v1/products/fortios/"
_PA_ENDOFLIFE_URL = "https://endoflife.date/api/v1/products/pan-os/"
_FORTINET_RSS_URL = "https://support.fortinet.com/rss/firmware.xml"
_HTTP_TIMEOUT_SECONDS = 3.0
_LIVE_CACHE_TTL_SECONDS = 86400
_EOS_SOON_DAYS = 180
_USER_AGENT = "FirewallMigrationTool"
_CACHE_SCHEMA_VERSION = 2
_MAX_PERSISTENT_CACHE_BYTES = 256 * 1024
_persistent_cache_path: Path | None = None

_VARIANT_SUFFIXES = ("-POE", "-DSL", "-3G4G", "-5G", "-WIFI")
_SERIAL_MODEL_RE = _re_compile(
    r"^(FGVM\d*|FGT\d+[A-Z]|FG\d+[A-Z]|FWF\d+[A-Z])[A-Z0-9]{8,}$",
    _RE_IGNORECASE,
)
_RSS_TITLE_RE = _re_compile(r"^FortiOS\s+(\d+\.\d+\.\d+)$")
_VERSION_RE = _re_compile(r"(\d+\.\d+\.\d+)")
_PANOS_VERSION_RE = _re_compile(r"(\d+\.\d+\.\d+)(?:-h(\d+))?", _RE_IGNORECASE)
_BRANCH_RE = _re_compile(r"(\d+\.\d+)")

_catalog_lock = Lock()
_catalog_cache: dict[str, Any] | None = None

_pa_catalog_lock = Lock()
_pa_catalog_cache: dict[str, Any] | None = None

_asa_catalog_lock = Lock()
_asa_catalog_cache: dict[str, Any] | None = None
_ASA_VERSION_RE = _re_compile(r"(\d+\.\d+)\((\d+)\)(?:\((\d+)\)|(\d+))?")

@dataclass(slots=True)
class _SourceCacheState:
    data: Any = None
    last_attempt_at: float | None = None
    last_success_at: float | None = None
    last_success_wall_at: str | None = None
    next_retry_at: float | None = None
    last_error: str | None = None
    failure_count: int = 0
    in_flight: Event | None = None


_PA_LIVE_SOURCE = "panos_endoflife"

_live_lock = Lock()
_persist_lock = Lock()
_live_cache = {
    "endoflife": _SourceCacheState(),
    "rss": _SourceCacheState(),
    _PA_LIVE_SOURCE: _SourceCacheState(),
}

def clear_lifecycle_cache() -> None:
    """Reset in-memory catalog and live-check caches (primarily for tests)."""
    global _catalog_cache, _pa_catalog_cache, _asa_catalog_cache
    catalog_snapshot.reset()
    with _asa_catalog_lock:
        _asa_catalog_cache = None
    with _catalog_lock:
        _catalog_cache = None
    with _pa_catalog_lock:
        _pa_catalog_cache = None
    with _live_lock:
        for state in _live_cache.values():
            state.data = None
            state.last_attempt_at = state.last_success_at = state.next_retry_at = None
            state.last_success_wall_at = None
            state.last_error = None
            state.failure_count = 0


def configure_persistent_lifecycle_cache(storage_dir: str | Path | None) -> None:
    """Load the validated FortiGate lifecycle cache for this application deployment."""
    global _persistent_cache_path
    _persistent_cache_path = Path(storage_dir) / "fortigate-lifecycle-cache.json" if storage_dir else None
    if _persistent_cache_path is None:
        return
    try:
        with _persistent_cache_path.open("rb") as stream:
            raw = stream.read(_MAX_PERSISTENT_CACHE_BYTES + 1)
        if len(raw) > _MAX_PERSISTENT_CACHE_BYTES:
            return
        payload = json_loads(raw.decode("utf-8"))
        if not isinstance(payload, dict) or payload.get("schema_version") != _CACHE_SCHEMA_VERSION:
            return
        sources = payload.get("sources")
        if not isinstance(sources, dict):
            return
        staged: dict[str, tuple[Any, str, float]] = {}
        for name in ("endoflife", "rss", _PA_LIVE_SOURCE):
            record = sources.get(name)
            if not isinstance(record, dict) or not isinstance(record.get("last_success_at"), str):
                continue
            data = record.get("data")
            if not _valid_cached_source_data(name, data):
                continue
            stamp = datetime.fromisoformat(record["last_success_at"])
            if stamp.tzinfo is None:
                continue
            age = (datetime.now(timezone.utc) - stamp.astimezone(timezone.utc)).total_seconds()
            if age < 0:
                continue
            staged[name] = (data, stamp.astimezone(timezone.utc).isoformat(), age)
        with _live_lock:
            for name, (data, stamp, age) in staged.items():
                state = _live_cache[name]
                state.data = data
                state.last_success_wall_at = stamp
                state.last_success_at = monotonic() - age
    except (OSError, UnicodeError, ValueError, TypeError):
        return


def _valid_cached_source_data(name: str, data: Any) -> bool:
    if not isinstance(data, dict) or not data:
        return False
    if name == "rss":
        return all(_BRANCH_RE.fullmatch(str(k)) and isinstance(v, str) and _VERSION_RE.fullmatch(v) and v.rsplit(".", 1)[0] == k for k, v in data.items())
    for branch, fields in data.items():
        if not _BRANCH_RE.fullmatch(str(branch)) or not isinstance(fields, dict):
            return False
        for field in ("release_date", "eoes", "eos"):
            value = fields.get(field)
            if value is not None and _valid_iso_date(value) != value:
                return False
        version_parser = _parse_panos_version_tuple if name == _PA_LIVE_SOURCE else _parse_version_tuple
        if fields.get("latest") is not None:
            parsed = version_parser(fields["latest"])
            if parsed is None or ".".join(map(str, parsed[:2])) != branch:
                return False
        if name == _PA_LIVE_SOURCE and fields.get("latest_date") is not None:
            if _valid_iso_date(fields["latest_date"]) != fields["latest_date"]:
                return False
    return True


def _persist_live_cache() -> None:
    with _persist_lock:
        _write_live_cache()


def _write_live_cache() -> None:
    path = _persistent_cache_path
    if path is None:
        return
    with _live_lock:
        sources = {
            name: {"data": state.data, "last_success_at": state.last_success_wall_at}
            for name, state in _live_cache.items()
            if state.data is not None and state.last_success_wall_at is not None
        }
    payload = {"schema_version": _CACHE_SCHEMA_VERSION, "sources": sources}
    raw = json_dumps(payload).encode("utf-8")
    if len(raw) > _MAX_PERSISTENT_CACHE_BYTES:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp_name, path)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)
    except OSError:
        return


def _load_bundled_catalog() -> dict[str, Any]:
    global _catalog_cache
    with _catalog_lock:
        if _catalog_cache is not None:
            return _catalog_cache
        if not _CATALOG_PATH.exists():
            _catalog_cache = {"updated_at": "", "branches": {}, "models": {}}
            return _catalog_cache
        data = json_loads(_CATALOG_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
        data.setdefault("updated_at", "")
        data.setdefault("branches", {})
        data.setdefault("models", {})
        _catalog_cache = data
        return _catalog_cache


def _parse_version_tuple(ver: str | None) -> tuple[int, ...] | None:
    if not ver:
        return None
    m = _VERSION_RE.search(str(ver).strip())
    if not m:
        return None
    return tuple(int(part) for part in m.group(1).split("."))


def _parse_iso_date(val: str | None) -> date | None:
    if not val:
        return None
    try:
        return date.fromisoformat(str(val).strip()[:10])
    except ValueError:
        return None


def _is_online_allowed(allow_online: bool | None) -> bool:
    if allow_online is not None:
        return bool(allow_online)
    for var in ("DISABLE_ONLINE_CHECKS", "FWMIGRATE_DISABLE_ONLINE_CHECKS"):
        disabled = _environ.get(var, "").strip().lower()
        if disabled in ("1", "true", "yes"):
            return False
    return True


def _fetch_endoflife_branches() -> dict[str, dict[str, str | None]]:
    """Fetch FortiOS branch lifecycle dates from endoflife.date."""
    req = Request(
        _ENDOFLIFE_URL,
        headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
    )
    with urlopen(req, timeout=_HTTP_TIMEOUT_SECONDS) as resp:
        raw = resp.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ValueError("endoflife.date response exceeds size limit")
    payload = json_loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
        raise ValueError("invalid endoflife.date response")
    releases = payload["result"].get("releases")
    if not isinstance(releases, list) or not releases:
        raise ValueError("missing lifecycle releases")
    out: dict[str, dict[str, str | None]] = {}
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        name = str(rel.get("name") or "").strip()
        if not _BRANCH_RE.fullmatch(name):
            continue
        latest_raw = rel.get("latest")
        latest_name: str | None = None
        if isinstance(latest_raw, dict):
            latest_name = str(latest_raw.get("name") or "").strip() or None
        elif isinstance(latest_raw, str):
            latest_name = latest_raw.strip() or None
        out[name] = {
            "release_date": _valid_iso_date(rel.get("releaseDate")),
            "eoes": _valid_iso_date(rel.get("eoasFrom")),
            "eos": _valid_iso_date(rel.get("eolFrom")),
            "latest": latest_name,
        }
    if not out:
        raise ValueError("no valid lifecycle releases")
    return out


def _valid_iso_date(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    parsed = _parse_iso_date(value)
    return parsed.isoformat() if parsed and len(value) == 10 else None


def _fetch_fortinet_rss_latest() -> dict[str, str]:
    """Fetch latest GA FortiOS patch versions per branch from Fortinet's firmware RSS."""
    req = Request(
        _FORTINET_RSS_URL,
        headers={"User-Agent": _USER_AGENT},
    )
    with urlopen(req, timeout=_HTTP_TIMEOUT_SECONDS) as resp:
        raw = resp.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ValueError("Fortinet RSS response exceeds size limit")
    raw_xml = raw.decode("utf-8-sig", errors="strict")

    root = ET.fromstring(raw_xml)
    if root.tag.lower() != "rss" or root.find("channel") is None:
        raise ValueError("invalid Fortinet RSS response")
    best: dict[str, tuple[tuple[int, ...], str]] = {}
    for item in root.findall(".//item"):
        title_el = item.find("title")
        if title_el is None or not title_el.text:
            continue
        title = title_el.text.strip()
        m = _RSS_TITLE_RE.match(title)
        if not m:
            continue
        ver = m.group(1)
        ver_tuple = _parse_version_tuple(ver)
        if ver_tuple is None:
            continue
        branch = ".".join(ver.split(".")[:2])
        prev = best.get(branch)
        if prev is None or ver_tuple > prev[0]:
            best[branch] = (ver_tuple, ver)

    if not best:
        raise ValueError("no GA FortiOS releases in RSS")
    return {branch: pair[1] for branch, pair in best.items()}


def is_live_cache_warm() -> bool:
    """Return True if the live lifecycle cache was fetched within the TTL window."""
    now = monotonic()
    with _live_lock:
        return all(
            _live_cache[name].last_success_at is not None
            and now - _live_cache[name].last_success_at < _LIVE_CACHE_TTL_SECONDS
            for name in ("endoflife", "rss")
        )


def _get_live_data(
    allow_online: bool | None,
    *,
    cache_only: bool = False,
) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    if not _is_online_allowed(allow_online):
        return None, None

    if cache_only:
        with _live_lock:
            return _live_cache["endoflife"].data, _live_cache["rss"].data
    return (
        _refresh_source("endoflife", _fetch_endoflife_branches),
        _refresh_source("rss", _fetch_fortinet_rss_latest),
    )


def _refresh_source(name: str, fetcher):
    """Refresh one source without holding the cache lock during I/O."""
    state = _live_cache[name]
    while True:
        with _live_lock:
            now = monotonic()
            if state.last_success_at is not None and now - state.last_success_at < _LIVE_CACHE_TTL_SECONDS:
                return state.data
            if state.next_retry_at is not None and now < state.next_retry_at:
                return state.data
            if state.in_flight is not None:
                waiter = state.in_flight
                owner = False
            else:
                waiter = Event()
                state.in_flight = waiter
                state.last_attempt_at = now
                owner = True
        if not owner:
            waiter.wait(timeout=_HTTP_TIMEOUT_SECONDS + 1)
            continue
        try:
            data = fetcher()
            if not data or not _valid_cached_source_data(name, data):
                raise ValueError("empty lifecycle response")
        except Exception as exc:
            with _live_lock:
                state.last_error = type(exc).__name__
                state.failure_count += 1
                state.next_retry_at = monotonic() + min(3600, 300 * (2 ** min(state.failure_count - 1, 4)))
                state.in_flight = None
                waiter.set()
                return state.data
        with _live_lock:
            state.data = data
            state.last_success_at = monotonic()
            state.last_success_wall_at = datetime.now(timezone.utc).isoformat()
            state.next_retry_at = None
            state.last_error = None
            state.failure_count = 0
            state.in_flight = None
            waiter.set()
        _persist_live_cache()
        return data


def _merge_branches(
    bundled_branches: dict[str, Any],
    eol_data: dict[str, Any] | None,
    rss_data: dict[str, str] | None,
) -> dict[str, dict[str, str | None]]:
    merged: dict[str, dict[str, str | None]] = {}
    for branch, meta in (bundled_branches or {}).items():
        if isinstance(meta, dict):
            merged[branch] = {
                "release_date": meta.get("release_date"),
                "eoes": meta.get("eoes"),
                "eos": meta.get("eos"),
                "latest": meta.get("latest"),
            }

    if eol_data:
        for branch, meta in eol_data.items():
            entry = merged.setdefault(
                branch,
                {"release_date": None, "eoes": None, "eos": None, "latest": None},
            )
            for field in ("release_date", "eoes", "eos"):
                if meta.get(field) and (bundled_branches.get(branch, {}).get("field_provenance", {}).get(field, {}).get("verification_status") != "verified"):
                    entry[field] = meta[field]
            live_latest = meta.get("latest")
            if live_latest:
                live_t = _parse_version_tuple(live_latest)
                cur_t = _parse_version_tuple(entry.get("latest"))
                if live_t is not None and (cur_t is None or live_t > cur_t):
                    entry["latest"] = live_latest

    if rss_data:
        for branch, rss_ver in rss_data.items():
            entry = merged.setdefault(
                branch,
                {"release_date": None, "eoes": None, "eos": None, "latest": None},
            )
            rss_t = _parse_version_tuple(rss_ver)
            cur_t = _parse_version_tuple(entry.get("latest"))
            if rss_t is not None and (cur_t is None or rss_t > cur_t):
                entry["latest"] = rss_ver

    return merged


def normalize_fortigate_model(raw_model: str | None) -> str:
    """Normalize raw FortiGate model tokens (e.g. 'FGT60F', 'FG100E') to canonical 'FG-60F'."""
    raw = str(raw_model or "").strip()
    if not raw or raw.lower() == "unknown":
        return ""

    upper = _re_sub(r"[\s_]+", "-", raw.upper())
    upper = _re_sub(r"-{2,}", "-", upper).strip("-")

    if upper.startswith(("FGVM", "FG-VM", "FORTIGATE-VM")):
        return "FG-VM"

    for prefix, canonical_prefix in (
        ("FORTIGATE-", "FG-"),
        ("FORTIGATE", "FG-"),
        ("FGT-", "FG-"),
        ("FGT", "FG-"),
        ("FG-", "FG-"),
        ("FG", "FG-"),
        ("FWF-", "FWF-"),
        ("FWF", "FWF-"),
        ("FGR-", "FGR-"),
        ("FGR", "FGR-"),
    ):
        if upper.startswith(prefix):
            rest = upper[len(prefix):].lstrip("-")
            if rest:
                return f"{canonical_prefix}{rest}"
            break

    return upper


def _model_indexes(models: dict[str, Any]) -> tuple[dict[str, str], dict[str, list[str]]]:
    aliases: dict[str, str] = {}
    collisions: dict[str, list[str]] = {}
    for model, entry in models.items():
        for alias in (model, *(entry.get("aliases") or [])):
            key = str(alias).strip().upper()
            if not key:
                continue
            previous = aliases.get(key)
            if previous is not None and previous != model:
                collisions.setdefault(key, sorted({previous, model}))
            else:
                aliases[key] = model
    for key in collisions:
        aliases.pop(key, None)
    return aliases, collisions


def derive_fortigate_model_from_serial(serial_raw: str | None, models: dict[str, Any] | None = None) -> str:
    """Resolve only catalog-declared serial prefixes; return no serial-derived guess."""
    serial = str(serial_raw or "").strip().upper()
    if not serial or serial.lower() == "unknown" or not models:
        return ""
    matches = [(str(prefix).upper(), model) for model, entry in models.items()
               for prefix in (entry.get("serial_prefixes") or []) if serial.startswith(str(prefix).upper())]
    if not matches:
        return ""
    longest = max(len(prefix) for prefix, _ in matches)
    candidates = {model for prefix, model in matches if len(prefix) == longest}
    return next(iter(candidates)) if len(candidates) == 1 else ""


def _lookup_model_entry(canonical_model: str, models: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    if not canonical_model:
        return "", None
    aliases, _ = _model_indexes(models)
    matched = aliases.get(canonical_model.upper())
    if matched:
        return matched, models[matched]
    return canonical_model, None


def _format_source_label(
    eol_data: dict[str, Any] | None,
    rss_data: dict[str, str] | None,
    updated_at: str,
) -> str:
    meta = _source_update_metadata()["sources"]
    active = [(name, meta[name]["freshness"]) for name, data in (("endoflife", eol_data), ("rss", rss_data)) if data is not None]
    if active:
        labels = {"endoflife": "endoflife.date", "rss": "Fortinet RSS"}
        states = {state for _, state in active}
        if "stale" in states and len(states) > 1:
            status = "Partial"
        elif "stale" in states:
            status = "Stale"
        elif "live" in states and "cached" in states:
            status = "Partial"
        elif "live" in states:
            status = "Live"
        else:
            status = "Cached"
        source_names = " + ".join(labels[name] for name, _ in active)
        return f"{status} ({source_names})" + (" · Snapshot fallback" if len(active) < 2 else "")
    return f"Offline snapshot ({updated_at})" if updated_at else "Offline snapshot"


def _source_freshness() -> str:
    now = monotonic()
    with _live_lock:
        states = tuple(_live_cache[name] for name in ("endoflife", "rss"))
        fresh = [s.last_success_at is not None and now - s.last_success_at < _LIVE_CACHE_TTL_SECONDS for s in states]
        available = [s.data is not None for s in states]
    if all(fresh):
        return "fresh"
    if any(fresh) and any(available):
        return "partial"
    if any(available):
        return "stale"
    return "offline"


def _source_update_metadata() -> dict[str, Any]:
    now = monotonic()
    details: dict[str, Any] = {}
    with _live_lock:
        for name in ("endoflife", "rss"):
            state = _live_cache[name]
            if state.last_success_at is None:
                freshness = "offline"
            elif now - state.last_success_at < _LIVE_CACHE_TTL_SECONDS:
                freshness = "live" if (state.last_attempt_at is not None and state.last_success_at >= state.last_attempt_at) else "cached"
            else:
                freshness = "stale"
            details[name] = {"freshness": freshness, "last_success_at": state.last_success_wall_at}
    successful = [v["last_success_at"] for v in details.values() if v["last_success_at"]]
    values = {v["freshness"] for v in details.values()}
    if values == {"live"}:
        aggregate = "fresh"
    elif values <= {"live", "cached"} and "live" in values:
        aggregate = "partial"
    elif values <= {"live", "cached"} and "cached" in values:
        aggregate = "fresh"
    elif "stale" in values and values != {"stale"}:
        aggregate = "partial"
    elif values == {"stale"}:
        aggregate = "stale"
    else:
        aggregate = "offline"
    return {"sources": details, "last_successful_update": max(successful) if successful else None, "freshness": aggregate}


def evaluate_fortigate_lifecycle(
    model_raw: str | None,
    firmware_raw: str | None,
    *,
    serial_raw: str | None = None,
    allow_online: bool | None = None,
    cache_only: bool = False,
    today: date | None = None,
) -> dict[str, Any]:
    """Evaluate FortiGate hardware & FortiOS branch lifecycle status."""
    ref_today = today or date.today()
    catalog = _load_bundled_catalog()
    centralized = catalog_snapshot.enabled()
    if centralized:
        catalog, catalog_meta = catalog_snapshot.read(catalog_snapshot.NAMES[0], catalog)
        needs_live_refresh = bool(cache_only and _is_online_allowed(allow_online) and catalog_snapshot.due())
        eol_data, rss_data = None, None
        branches = catalog.get("branches") or {}
        source_label = catalog_meta["source_label"]
        source_meta = {"sources": catalog_meta["source_updates"], "last_successful_update": catalog_meta["last_successful_update"]}
    else:
        needs_live_refresh = bool(cache_only and _is_online_allowed(allow_online) and not is_live_cache_warm())
        eol_data, rss_data = _get_live_data(allow_online, cache_only=cache_only)
        branches = _merge_branches(catalog.get("branches") or {}, eol_data, rss_data)
        source_label = _format_source_label(eol_data, rss_data, str(catalog.get("updated_at") or ""))
        source_meta = _source_update_metadata()
    updated_at = str(catalog.get("updated_at") or "")
    models = catalog.get("models") or {}

    effective_model_raw = str(model_raw or "").strip()
    if not effective_model_raw or effective_model_raw.lower() == "unknown":
        effective_model_raw = derive_fortigate_model_from_serial(serial_raw, models)

    canonical_model = normalize_fortigate_model(effective_model_raw)
    matched_key, model_entry = _lookup_model_entry(canonical_model, models)
    is_vm = bool(model_entry.get("is_vm")) if model_entry else (canonical_model == "FG-VM")
    display_model = (
        str(model_entry.get("display_name") or matched_key)
        if model_entry
        else (canonical_model or str(effective_model_raw or "Unknown"))
    )

    field_status = (model_entry or {}).get("field_verification", {})
    hw_verified = bool(model_entry) and field_status.get("eos", model_entry.get("verification_status") in (None, "verified")) == "verified"
    hw_eos_str = model_entry.get("eos") if model_entry and hw_verified else None
    hw_eos_date = _parse_iso_date(hw_eos_str)
    last_supported_verified = bool(model_entry) and field_status.get("last_supported_firmware") == "verified"
    last_supported = str(model_entry.get("last_supported_firmware") or "") if model_entry and last_supported_verified else ""
    recommended_verified = bool(model_entry) and field_status.get("recommended_firmware") == "verified"

    if is_vm:
        hw_status = "vm"
    elif model_entry is None or not hw_verified:
        hw_status = "unknown"
    elif hw_eos_date is not None:
        days_left = (hw_eos_date - ref_today).days
        if days_left < 0:
            hw_status = "eos"
        elif days_left <= _EOS_SOON_DAYS:
            hw_status = "eos_soon"
        else:
            hw_status = "active"
    else:
        hw_status = "unknown"

    fw_str = str(firmware_raw or "").strip()
    fw_ver_match = _VERSION_RE.search(fw_str)
    fw_version = fw_ver_match.group(1) if fw_ver_match else (fw_str if fw_str and fw_str.lower() != "unknown" else "")
    fw_branch_match = _BRANCH_RE.search(fw_version or fw_str)
    fw_branch = fw_branch_match.group(1) if fw_branch_match else ""

    branch_meta = branches.get(fw_branch) if fw_branch else None
    eoes_str = branch_meta.get("eoes") if branch_meta else None
    branch_eos_str = branch_meta.get("eos") if branch_meta else None
    latest_in_branch = branch_meta.get("latest") if branch_meta else None
    global_latest = max((meta.get("latest") for meta in branches.values() if meta.get("latest")), key=lambda x: _parse_version_tuple(x) or (), default=None)
    latest_compatible = None  # Branch compatibility alone does not establish patch compatibility.

    eoes_date = _parse_iso_date(eoes_str)
    branch_eos_date = _parse_iso_date(branch_eos_str)

    if not branch_meta or (branch_eos_date is None and eoes_date is None):
        branch_status = "unknown"
    elif branch_eos_date is not None and branch_eos_date < ref_today:
        branch_status = "eos"
    elif eoes_date is not None and eoes_date <= ref_today:
        branch_status = "eoes"
    else:
        branch_status = "supported"

    fw_tuple = _parse_version_tuple(fw_version)
    latest_tuple = _parse_version_tuple(latest_in_branch)
    if fw_tuple is None or latest_tuple is None:
        patch_status = "unknown"
    elif fw_tuple < latest_tuple:
        patch_status = "update_available"
    else:
        patch_status = "up_to_date"

    last_supported_capped_eos = False
    if last_supported and last_supported.lower() not in ("active", "unknown"):
        cap_branch_m = _BRANCH_RE.search(last_supported)
        if cap_branch_m:
            cap_meta = branches.get(cap_branch_m.group(1))
            cap_eos = _parse_iso_date(cap_meta.get("eos") if cap_meta else None)
            if cap_eos is not None and cap_eos < ref_today:
                last_supported_capped_eos = True

    if hw_status == "eos":
        badge_text = "Hardware EOS"
        badge_variant = "deny"
    elif branch_status == "eos":
        badge_text = "Branch EOS"
        badge_variant = "deny"
    elif hw_status == "eos_soon":
        badge_text = "Hardware EOS Soon"
        badge_variant = "warn"
    elif hw_status in ("unknown", "vm"):
        badge_text = "Hardware Unverified"
        badge_variant = "muted"
    elif branch_status == "eoes":
        badge_text = "Branch EOES"
        badge_variant = "warn"
    elif patch_status == "update_available" and latest_in_branch:
        badge_text = f"Patch Available ({latest_in_branch})"
        badge_variant = "warn"
    elif branch_status == "supported" and patch_status == "up_to_date":
        badge_text = "Lifecycle OK · Up to Date"
        badge_variant = "allow"
    elif branch_status == "supported":
        badge_text = "Branch Supported"
        badge_variant = "allow"
    else:
        badge_text = "Lifecycle Unknown"
        badge_variant = "muted"

    return {
        "model_raw": str(effective_model_raw or "Unknown"),
        "model_canonical": canonical_model or "Unknown",
        "model_display": display_model or "Unknown",
        "model_known": model_entry is not None,
        "hardware_verified": hw_verified,
        "field_verification": field_status,
        "is_vm": is_vm,
        "hw_eoo": model_entry.get("eoo") if model_entry and field_status.get("eoo") == "verified" else None,
        "hw_lsed": model_entry.get("lsed") if model_entry and field_status.get("lsed") == "verified" else None,
        "hw_eos": hw_eos_str,
        "hw_status": hw_status,
        "last_supported_firmware": last_supported if last_supported_verified else "Unknown",
        "final_supported_firmware_branch": last_supported if last_supported_verified else None,
        "last_supported_capped_eos": last_supported_capped_eos,
        "firmware_version": fw_version or "Unknown",
        "firmware_branch": fw_branch or "Unknown",
        "branch_eoes": eoes_str,
        "branch_eos": branch_eos_str,
        "branch_status": branch_status,
        "latest_in_branch": latest_in_branch,
        "global_latest_firmware": global_latest,
        "latest_compatible_firmware": latest_compatible,
        "recommended_firmware": model_entry.get("recommended_firmware") if model_entry and recommended_verified else None,
        "upgrade_recommendation": latest_compatible if latest_compatible and hw_verified else None,
        "patch_status": patch_status,
        "badge_text": badge_text,
        "badge_variant": badge_variant,
        "source_label": source_label,
        "data_freshness": catalog_meta["data_freshness"] if centralized else (_source_freshness() if eol_data or rss_data else "offline"),
        "source_updates": source_meta["sources"],
        "last_successful_update": source_meta["last_successful_update"],
        "snapshot_updated_at": updated_at,
        "needs_live_refresh": needs_live_refresh,
        "today": ref_today.isoformat(),
    }


# ── Palo Alto PAN-OS Branch & Hotfix Patch Lifecycle ─────────────────────────


def _load_pa_bundled_catalog() -> dict[str, Any]:
    global _pa_catalog_cache
    with _pa_catalog_lock:
        if _pa_catalog_cache is not None:
            return _pa_catalog_cache
        if not _PA_CATALOG_PATH.exists():
            _pa_catalog_cache = {"schema_version": 2, "updated_at": "", "branches": {}, "models": {}}
            return _pa_catalog_cache
        try:
            data = json_loads(_PA_CATALOG_PATH.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, ValueError):
            data = None
        if not _valid_pa_catalog(data):
            data = {"schema_version": 2, "updated_at": "", "branches": {}, "models": {}}
        data.setdefault("updated_at", "")
        data.setdefault("branches", {})
        data.setdefault("models", {})
        _pa_catalog_cache = data
        return _pa_catalog_cache


def _valid_pa_catalog(data: Any) -> bool:
    if not isinstance(data, dict) or data.get("schema_version") != 2:
        return False
    branches, models = data.get("branches"), data.get("models")
    if not isinstance(branches, dict) or not isinstance(models, dict):
        return False
    for branch, entry in branches.items():
        if not _BRANCH_RE.fullmatch(str(branch)) or not isinstance(entry, dict):
            return False
        fields = entry.get("field_verification")
        if not isinstance(fields, dict):
            return False
        for field in ("release_date", "standard_support_end", "extended_support_end"):
            value = entry.get(field)
            if value is not None and _valid_iso_date(value) != value:
                return False
            if fields.get(field) == "verified" and value is None:
                return False
        if entry.get("latest") is not None and _parse_panos_version_tuple(entry["latest"]) is None:
            return False
    for canonical, entry in models.items():
        if not isinstance(canonical, str) or not isinstance(entry, dict):
            return False
        if not isinstance(entry.get("aliases", []), list) or not isinstance(entry.get("field_verification"), dict):
            return False
        for field in ("end_of_sale", "end_of_life"):
            value = entry.get(field)
            if value is not None and _valid_iso_date(value) != value:
                return False
    return True


def _parse_panos_version_tuple(ver: str | None) -> tuple[int, int, int, int] | None:
    """Parse PAN-OS version + optional hotfix (e.g. '10.2.7-h3' -> (10, 2, 7, 3))."""
    if not ver:
        return None
    m = _PANOS_VERSION_RE.fullmatch(str(ver).strip())
    if not m:
        return None
    major, minor, patch = (int(p) for p in m.group(1).split("."))
    hotfix = int(m.group(2)) if m.group(2) else 0
    return (major, minor, patch, hotfix)


def is_pa_live_cache_warm() -> bool:
    """Return True if the PAN-OS live lifecycle cache was fetched within the TTL window."""
    with _live_lock:
        state = _live_cache[_PA_LIVE_SOURCE]
        return state.last_success_at is not None and monotonic() - state.last_success_at < _LIVE_CACHE_TTL_SECONDS


def _fetch_panos_endoflife_branches() -> dict[str, dict[str, str | None]]:
    """Fetch PAN-OS branch EOL dates & latest hotfix patch from endoflife.date."""
    req = Request(
        _PA_ENDOFLIFE_URL,
        headers={"User-Agent": _USER_AGENT, "Accept": "application/json"},
    )
    with urlopen(req, timeout=_HTTP_TIMEOUT_SECONDS) as resp:
        raw = resp.read(1_000_001)
    if len(raw) > 1_000_000:
        raise ValueError("endoflife.date PAN-OS response exceeds size limit")
    payload = json_loads(raw.decode("utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("result"), dict):
        raise ValueError("invalid endoflife.date PAN-OS response")
    releases = payload["result"].get("releases")
    if not isinstance(releases, list) or not releases:
        raise ValueError("missing PAN-OS lifecycle releases")
    out: dict[str, dict[str, str | None]] = {}
    for rel in releases:
        if not isinstance(rel, dict):
            continue
        name = str(rel.get("name") or "").strip()
        if not _BRANCH_RE.fullmatch(name):
            continue
        latest_raw = rel.get("latest")
        latest_name: str | None = None
        latest_date: str | None = None
        if isinstance(latest_raw, dict):
            latest_name = str(latest_raw.get("name") or "").strip() or None
            latest_date = str(latest_raw.get("date") or "").strip() or None
        elif isinstance(latest_raw, str):
            latest_name = latest_raw.strip() or None
        out[name] = {
            "release_date": _valid_iso_date(rel.get("releaseDate")),
            "eos": _valid_iso_date(rel.get("eolFrom")),
            "latest": latest_name,
            "latest_date": _valid_iso_date(latest_date),
        }
    if not out:
        raise ValueError("no valid PAN-OS lifecycle releases")
    return out


def _get_pa_live_data(
    allow_online: bool | None,
    *,
    cache_only: bool = False,
) -> dict[str, dict[str, str | None]] | None:
    if not _is_online_allowed(allow_online):
        return None
    if cache_only:
        with _live_lock:
            return _live_cache[_PA_LIVE_SOURCE].data
    return _refresh_source(_PA_LIVE_SOURCE, _fetch_panos_endoflife_branches)


def _merge_pa_branches(
    bundled_branches: dict[str, Any],
    live_data: dict[str, dict[str, str | None]] | None,
) -> dict[str, dict[str, str | None]]:
    merged: dict[str, dict[str, str | None]] = {}
    for branch, meta in (bundled_branches or {}).items():
        if isinstance(meta, dict):
            merged[branch] = {
                "release_date": meta.get("release_date"),
                "eos": meta.get("eos"),
                "standard_support_end": meta.get("standard_support_end"),
                "extended_support_end": meta.get("extended_support_end"),
                "latest": meta.get("latest"),
                "latest_date": meta.get("latest_date"),
                "field_verification": meta.get("field_verification", {}),
            }

    if live_data:
        for branch, meta in live_data.items():
            entry = merged.setdefault(
                branch,
                {"release_date": None, "eos": None, "latest": None, "latest_date": None},
            )
            live_latest = meta.get("latest")
            if live_latest:
                live_t = _parse_panos_version_tuple(live_latest)
                if (live_t is not None and ".".join(map(str, live_t[:2])) == branch
                        and entry.get("field_verification", {}).get("latest") != "verified"
                        and live_t >= (_parse_panos_version_tuple(entry.get("latest")) or ())):
                    entry["latest"] = live_latest
                    # Keep release/version pairs together; never retain a stale date.
                    if meta.get("latest_date") or live_latest != bundled_branches.get(branch, {}).get("latest"):
                        entry["latest_date"] = meta.get("latest_date")
    return merged


def _pa_model_indexes(models: dict[str, Any]) -> tuple[dict[str, str], dict[str, list[str]]]:
    aliases: dict[str, str] = {}
    collisions: dict[str, list[str]] = {}
    for canonical, entry in models.items():
        if not isinstance(entry, dict):
            continue
        for value in (canonical, *(entry.get("aliases") or [])):
            alias = str(value).strip().upper()
            if not alias:
                continue
            previous = aliases.get(alias)
            if previous is not None and previous != canonical:
                collisions[alias] = sorted({previous, canonical})
            else:
                aliases[alias] = canonical
    for alias in collisions:
        aliases.pop(alias, None)
    return aliases, collisions


def _lookup_pa_model(model_raw: str | None, models: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    alias = str(model_raw or "").strip().upper()
    if not alias or alias in {"UNKNOWN", "N/A", "-"}:
        return "", None
    aliases, _collisions = _pa_model_indexes(models)
    canonical = aliases.get(alias)
    return (canonical, models.get(canonical)) if canonical else ("", None)


def derive_paloalto_model_from_serial(serial_raw: str | None, models: dict[str, Any]) -> str:
    """Resolve only explicitly verified serial prefixes; never expose the serial itself."""
    serial = str(serial_raw or "").strip().upper()
    if not serial or serial in {"UNKNOWN", "N/A", "-"}:
        return ""
    matches: list[tuple[str, str]] = []
    for canonical, entry in models.items():
        fields = entry.get("field_verification") or {}
        if fields.get("serial_prefixes") != "verified":
            continue
        for prefix in entry.get("serial_prefixes") or []:
            normalized = str(prefix).strip().upper()
            if normalized and serial.startswith(normalized):
                matches.append((normalized, canonical))
    if not matches:
        return ""
    longest = max(len(prefix) for prefix, _ in matches)
    candidates = {canonical for prefix, canonical in matches if len(prefix) == longest}
    return next(iter(candidates)) if len(candidates) == 1 else ""


def _pa_source_metadata() -> dict[str, Any]:
    with _live_lock:
        state = _live_cache[_PA_LIVE_SOURCE]
        now = monotonic()
        if state.last_success_at is None:
            freshness = "offline"
        elif now - state.last_success_at >= _LIVE_CACHE_TTL_SECONDS:
            freshness = "stale"
        elif state.last_attempt_at is not None and state.last_success_at >= state.last_attempt_at:
            freshness = "live"
        else:
            freshness = "cached"
        return {
            "freshness": freshness,
            "last_success_at": state.last_success_wall_at,
            "last_error": state.last_error,
            "last_attempt_at": state.last_attempt_at,
        }


def evaluate_paloalto_lifecycle(
    version_raw: str | None,
    *,
    model_raw: str | None = None,
    serial_raw: str | None = None,
    is_exact_version: bool = True,
    allow_online: bool | None = None,
    cache_only: bool = False,
    today: date | None = None,
) -> dict[str, Any]:
    """Evaluate PAN-OS lifecycle using independently verified catalog fields."""
    ref_today = today or date.today()
    catalog = _load_pa_bundled_catalog()
    centralized = catalog_snapshot.enabled()
    if centralized:
        catalog, catalog_meta = catalog_snapshot.read(catalog_snapshot.NAMES[2], catalog)
        needs_live_refresh = bool(cache_only and _is_online_allowed(allow_online) and catalog_snapshot.due())
        branches = catalog.get("branches") or {}
        source_label = catalog_meta["source_label"]
        freshness = catalog_meta["data_freshness"]
        source_meta = {"freshness": freshness, "last_success_at": catalog_meta["last_successful_update"]}
    else:
        needs_live_refresh = bool(cache_only and _is_online_allowed(allow_online) and not is_pa_live_cache_warm())
        live_data = _get_pa_live_data(allow_online, cache_only=cache_only)
        branches = _merge_pa_branches(catalog.get("branches") or {}, live_data)
        source_meta = _pa_source_metadata()
        freshness = source_meta["freshness"]
        source_label = {
            "live": "Bundled official lifecycle + fresh endoflife.date firmware",
            "cached": "Bundled official lifecycle + cached endoflife.date firmware",
            "stale": "Bundled official lifecycle + stale endoflife.date firmware",
            "offline": "Bundled official lifecycle; firmware feed offline",
        }[freshness]
    updated_at = str(catalog.get("updated_at") or "")

    ver_str = str(version_raw or "").strip()
    ver_match = _PANOS_VERSION_RE.fullmatch(ver_str)
    panos_version = ver_match.group(0) if ver_match else (ver_str if ver_str and ver_str not in ("-", "Unknown") else "")
    branch_match = _BRANCH_RE.search(panos_version or ver_str)
    panos_branch = branch_match.group(1) if branch_match else ""

    branch_meta = branches.get(panos_branch) if panos_branch else None
    branch_verification = (branch_meta or {}).get("field_verification") or {}
    standard_end = branch_meta.get("standard_support_end") if branch_meta else None
    extended_end = branch_meta.get("extended_support_end") if branch_meta else None
    # Legacy entries are third-party evidence and are not promoted to verified support dates.
    if branch_meta and "field_verification" not in branch_meta:
        standard_end = None
        extended_end = None
    branch_eos_str = extended_end if branch_verification.get("extended_support_end") == "verified" else None
    latest_in_branch = branch_meta.get("latest") if branch_meta else None
    latest_date = branch_meta.get("latest_date") if branch_meta else None
    branch_eos_date = _parse_iso_date(standard_end) if branch_verification.get("standard_support_end") == "verified" else None
    extended_date = _parse_iso_date(extended_end) if branch_verification.get("extended_support_end") == "verified" else None
    if branch_eos_date is None:
        software_status = "unknown"
    elif ref_today <= branch_eos_date:
        software_status = "standard_support"
    elif extended_date is not None and ref_today <= extended_date:
        software_status = "extended_support"
    elif extended_date is not None:
        software_status = "eos"
    else:
        software_status = "unknown"
    if software_status == "eos":
        branch_status = "eos"
    elif software_status == "unknown":
        branch_status = "unknown"
    elif software_status == "extended_support" and extended_date and 0 <= (extended_date - ref_today).days <= _EOS_SOON_DAYS:
        branch_status = "eos_soon"
    else:
        branch_status = "supported"

    ver_tuple = _parse_panos_version_tuple(panos_version)
    latest_tuple = _parse_panos_version_tuple(latest_in_branch)
    if not is_exact_version or ver_tuple is None or latest_tuple is None:
        patch_status = "unknown"
    elif ver_tuple < latest_tuple:
        patch_status = "update_available"
    else:
        patch_status = "up_to_date"

    models = catalog.get("models") or {}
    effective_model = model_raw or derive_paloalto_model_from_serial(serial_raw, models)
    canonical_model, model_entry = _lookup_pa_model(effective_model, models)
    model_fields = (model_entry or {}).get("field_verification") or {}
    hardware_eol = model_entry.get("end_of_life") if model_entry and model_fields.get("end_of_life") == "verified" else None
    hardware_eos = model_entry.get("end_of_sale") if model_entry and model_fields.get("end_of_sale") == "verified" else None
    hardware_verified = bool(model_entry and hardware_eol)
    hardware_status = "unknown"
    hardware_eol_date = _parse_iso_date(hardware_eol)
    if hardware_eol_date:
        hardware_status = "eol" if ref_today > hardware_eol_date else (
            "eol_soon" if (hardware_eol_date - ref_today).days <= _EOS_SOON_DAYS else "active"
        )

    supported_branches = (model_entry or {}).get("supported_branches") or {}
    compatibility_verified = bool(model_entry and model_fields.get("supported_branches") == "verified")
    if not model_entry or not compatibility_verified or not panos_branch:
        compatibility_status = "unverified"
    elif panos_branch in supported_branches:
        compatibility_status = "compatible"
    else:
        compatibility_status = "incompatible"
    exact_version_known = bool(is_exact_version and ver_tuple is not None)
    latest_compatible = None  # No official patch-level compatibility feed is available in the captured sources.
    final_supported_os = (model_entry or {}).get("last_supported_os") if model_fields.get("last_supported_os") == "verified" else None
    final_supported_branch = final_supported_os if final_supported_os in branches else None
    hardware_specific_support_status = "not_applicable"
    if final_supported_branch and final_supported_branch == panos_branch:
        if hardware_eol_date is None:
            hardware_specific_support_status = "unverified"
        elif ref_today <= hardware_eol_date:
            if branch_eos_date is not None and ref_today <= branch_eos_date:
                hardware_specific_support_status = "standard_support"
            elif branch_eos_date is not None:
                hardware_specific_support_status = "extended_support"
                software_status = "extended_support"
                branch_status = "eos_soon" if (hardware_eol_date - ref_today).days <= _EOS_SOON_DAYS else "supported"
            else:
                hardware_specific_support_status = "unverified"
        else:
            hardware_specific_support_status = "eos"
            software_status = "eos"
            branch_status = "eos"
    firmware_list = catalog.get("firmware_releases") or []
    recommendation = None
    if hardware_verified and compatibility_status == "compatible" and exact_version_known:
        candidates = [r for r in firmware_list if isinstance(r, dict) and r.get("compatibility_status") == "verified"
                      and r.get("branch") == panos_branch and _parse_panos_version_tuple(r.get("version"))]
        if candidates:
            recommendation = max(candidates, key=lambda r: _parse_panos_version_tuple(r["version"]))["version"]

    global_latest = max((meta.get("latest") for meta in branches.values() if meta.get("latest")),
                        key=lambda value: _parse_panos_version_tuple(value) or (), default=None)
    compatible_patch_status = "unknown"
    preferred_release = None
    preferred_status = "unverified"
    if branch_status == "eos" or hardware_status == "eol":
        badge_text = "Branch EOL"
        badge_variant = "deny"
    elif not hardware_verified:
        badge_text = "Hardware Compatibility Unverified"
        badge_variant = "muted"
    elif compatibility_status == "incompatible":
        badge_text = "PAN-OS Incompatible"
        badge_variant = "deny"
    elif hardware_status == "eol_soon":
        badge_text = "Hardware EOL Soon"
        badge_variant = "warn"
    elif patch_status == "update_available" and latest_in_branch and recommendation:
        badge_text = f"Patch Available ({latest_in_branch})"
        badge_variant = "warn"
    elif patch_status == "update_available" and latest_in_branch:
        badge_text = "Update Available; Compatibility Unverified"
        badge_variant = "warn"
    elif branch_status == "eos_soon":
        badge_text = "Branch EOL Soon"
        badge_variant = "warn"
    elif branch_status == "supported" and compatibility_status == "compatible" and patch_status == "up_to_date":
        badge_text = "PAN-OS Up to Date"
        badge_variant = "allow"
    elif branch_status == "supported" and compatibility_status == "compatible":
        badge_text = "Branch Supported"
        badge_variant = "allow"
    else:
        badge_text = "PAN-OS Lifecycle Unknown"
        badge_variant = "muted"

    return {
        "panos_version": panos_version or "Unknown",
        "panos_branch": panos_branch or "Unknown",
        "is_exact_version": bool(is_exact_version),
        "branch_eos": branch_eos_str,
        "branch_status": branch_status,
        "software_status": software_status,
        "standard_support_end": standard_end if branch_verification.get("standard_support_end") == "verified" else None,
        "extended_support_end": extended_end if branch_verification.get("extended_support_end") == "verified" else None,
        "hardware_model": (model_entry or {}).get("display_name") if model_entry else (str(model_raw or "Unknown")),
        "hardware_model_canonical": canonical_model or "Unknown",
        "hardware_verified": hardware_verified,
        "hardware_status": hardware_status,
        "hardware_end_of_sale": hardware_eos,
        "hardware_end_of_life": hardware_eol,
        "hardware_specific_support_end": hardware_eol if final_supported_branch == panos_branch else None,
        "hardware_specific_support_status": hardware_specific_support_status,
        "final_supported_os": final_supported_os,
        "firmware_compatibility_status": compatibility_status,
        "installed_version_evidence": "exact" if exact_version_known else ("schema_only" if not is_exact_version and panos_branch else "unknown"),
        "latest_in_branch": latest_in_branch,
        "latest_date": latest_date,
        "global_latest_firmware": global_latest,
        "latest_compatible_firmware": latest_compatible,
        "latest_compatible_patch_status": compatible_patch_status,
        "recommended_firmware": recommendation,
        "preferred_release": preferred_release,
        "preferred_release_status": preferred_status,
        "support_entitlement": "unknown",
        "field_verification": {
            "standard_support_end": branch_verification.get("standard_support_end", "unverified"),
            "extended_support_end": branch_verification.get("extended_support_end", "unverified"),
            "hardware_end_of_sale": model_fields.get("end_of_sale", "unverified"),
            "hardware_end_of_life": model_fields.get("end_of_life", "unverified"),
            "compatibility": model_fields.get("supported_branches", "unverified"),
            "latest_firmware": "unverified",
            "preferred_release": preferred_status,
        },
        "field_provenance": {
            "software_lifecycle": catalog.get("sources", {}).get("software"),
            "hardware_lifecycle": (model_entry or {}).get("provenance", {}).get("hardware"),
            "firmware_compatibility": (model_entry or {}).get("provenance", {}).get("compatibility"),
            "latest_firmware": _PA_ENDOFLIFE_URL if latest_in_branch else None,
            "preferred_release": None,
        },
        "patch_status": patch_status,
        "badge_text": badge_text,
        "badge_variant": badge_variant,
        "source_label": source_label,
        "data_freshness": "fresh" if freshness == "live" else freshness,
        "source_updates": catalog_meta["source_updates"] if centralized else {_PA_LIVE_SOURCE: {k: v for k, v in source_meta.items() if k != "last_attempt_at"}},
        "last_successful_update": source_meta["last_success_at"],
        "snapshot_updated_at": updated_at,
        "needs_live_refresh": needs_live_refresh,
        "today": ref_today.isoformat(),
    }


def _load_asa_catalog() -> dict[str, Any]:
    global _asa_catalog_cache
    with _asa_catalog_lock:
        if _asa_catalog_cache is not None:
            return _asa_catalog_cache
        if not _ASA_CATALOG_PATH.exists():
            _asa_catalog_cache = {"updated_at": "", "branches": {}}
            return _asa_catalog_cache
        data = json_loads(_ASA_CATALOG_PATH.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            data = {}
        data.setdefault("updated_at", "")
        data.setdefault("branches", {})
        _asa_catalog_cache = data
        return _asa_catalog_cache


def _parse_asa_version(ver: str | None) -> tuple[str | None, tuple[int, ...] | None]:
    if not ver:
        return None, None
    m = _ASA_VERSION_RE.search(str(ver).strip())
    if not m:
        return None, None
    branch = m.group(1)
    major, minor = (int(p) for p in branch.split(".", 1))
    maint = int(m.group(2))
    interim = int(m.group(3) or m.group(4) or 0)
    return branch, (major, minor, maint, interim)


def evaluate_cisco_asa_lifecycle(
    asa_version: str | None,
    *,
    platform_hint: str | None = None,
    today: date | None = None,
) -> dict[str, Any]:
    """Evaluate Cisco ASA OS branch lifecycle status from the offline snapshot catalog."""
    ref_today = today or date.today()
    catalog = _load_asa_catalog()
    centralized = catalog_snapshot.enabled()
    if centralized:
        catalog, catalog_meta = catalog_snapshot.read(catalog_snapshot.NAMES[3], catalog)
    else:
        catalog_meta = {"source_label": "Offline snapshot", "data_freshness": "offline", "last_successful_update": None, "source_updates": {}}
    branches = catalog.get("branches") or {}
    updated_at = str(catalog.get("updated_at") or "")

    branch, parsed_ver = _parse_asa_version(asa_version)
    branch_info = branches.get(branch) if branch else None

    branch_eos_str = str(branch_info.get("eos") or "") if isinstance(branch_info, dict) else ""
    branch_eos_date = _parse_iso_date(branch_eos_str)
    latest_in_branch = str(branch_info.get("latest") or "") if isinstance(branch_info, dict) else ""
    latest_date = str(branch_info.get("latest_date") or "") if isinstance(branch_info, dict) else ""

    if branch_eos_date is not None:
        days_left = (branch_eos_date - ref_today).days
        if days_left < 0:
            branch_status = "eos"
        elif days_left <= _EOS_SOON_DAYS:
            branch_status = "eos_soon"
        else:
            branch_status = "supported"
    else:
        branch_status = "unknown"

    patch_status = "unknown"
    if parsed_ver and latest_in_branch:
        _, latest_parsed = _parse_asa_version(latest_in_branch)
        if latest_parsed is not None:
            patch_status = "up_to_date" if parsed_ver >= latest_parsed else "update_available"

    if branch_status == "eos":
        badge_text = "Branch EOL"
        badge_variant = "deny"
    elif patch_status == "update_available" and latest_in_branch:
        badge_text = f"Patch Available ({latest_in_branch})"
        badge_variant = "warn"
    elif branch_status == "eos_soon":
        badge_text = "Branch EOL Soon"
        badge_variant = "warn"
    elif branch_status == "supported":
        badge_text = "ASA Branch Supported"
        badge_variant = "allow"
    else:
        badge_text = "ASA Lifecycle Unknown"
        badge_variant = "muted"

    return {
        "asa_version": asa_version or "Unknown",
        "asa_branch": branch or "Unknown",
        "platform_hint": platform_hint or "Unknown",
        "branch_eos": branch_eos_str or None,
        "branch_status": branch_status,
        "latest_in_branch": latest_in_branch or None,
        "latest_date": latest_date or None,
        "patch_status": patch_status,
        "badge_text": badge_text,
        "badge_variant": badge_variant,
        **catalog_meta,
        "source_label": catalog_meta["source_label"] if centralized else (f"Offline snapshot ({updated_at})" if updated_at else "Offline snapshot"),
        "snapshot_updated_at": updated_at,
        "needs_live_refresh": bool(centralized and catalog_snapshot.due()),
        "today": ref_today.isoformat(),
    }


