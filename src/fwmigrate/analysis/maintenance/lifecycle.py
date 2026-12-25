"""Evaluate firmware and hardware lifecycle from validated catalog snapshots."""

from __future__ import annotations

from datetime import date
from json import loads as json_loads
from pathlib import Path
from re import IGNORECASE as _RE_IGNORECASE, compile as _re_compile, sub as _re_sub
from threading import Lock
from typing import Any

from . import catalog_snapshot

_DATA_DIR = Path(__file__).resolve().parent / "lifecycle_data"
_CATALOG_PATH = _DATA_DIR / "fortigate_lifecycle.json"
_PA_CATALOG_PATH = _DATA_DIR / "paloalto_lifecycle.json"
_ASA_CATALOG_PATH = _DATA_DIR / "cisco_asa_lifecycle.json"
_EOS_SOON_DAYS = 180

_VARIANT_SUFFIXES = ("-POE", "-DSL", "-3G4G", "-5G", "-WIFI")
_SERIAL_MODEL_RE = _re_compile(
    r"^(FGVM\d*|FGT\d+[A-Z]|FG\d+[A-Z]|FWF\d+[A-Z])[A-Z0-9]{8,}$",
    _RE_IGNORECASE,
)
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

def clear_lifecycle_cache() -> None:
    """Reset bundled and resolved catalogs (primarily for tests)."""
    global _catalog_cache, _pa_catalog_cache, _asa_catalog_cache
    catalog_snapshot.reset()
    with _catalog_lock:
        _catalog_cache = None
    with _pa_catalog_lock:
        _pa_catalog_cache = None
    with _asa_catalog_lock:
        _asa_catalog_cache = None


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


def _valid_iso_date(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    parsed = _parse_iso_date(value)
    return parsed.isoformat() if parsed and len(value) == 10 else None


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
    catalog, catalog_meta = catalog_snapshot.read(catalog_snapshot.NAMES[0], _load_bundled_catalog())
    needs_live_refresh = bool(cache_only and allow_online is not False and catalog_snapshot.due())
    branches = catalog.get("branches") or {}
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
        **catalog_meta,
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
    catalog, catalog_meta = catalog_snapshot.read(catalog_snapshot.NAMES[2], _load_pa_bundled_catalog())
    needs_live_refresh = bool(cache_only and allow_online is not False and catalog_snapshot.due())
    branches = catalog.get("branches") or {}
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
            "latest_firmware": ((branch_meta or {}).get("field_provenance", {}).get("latest", {}).get("source")
                                or (branch_meta or {}).get("firmware_source", {}).get("feed")) if latest_in_branch else None,
            "preferred_release": None,
        },
        "patch_status": patch_status,
        "badge_text": badge_text,
        "badge_variant": badge_variant,
        **catalog_meta,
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
    """Evaluate Cisco ASA OS branch lifecycle status from the resolved catalog."""
    ref_today = today or date.today()
    catalog, catalog_meta = catalog_snapshot.read(catalog_snapshot.NAMES[3], _load_asa_catalog())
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
        "snapshot_updated_at": updated_at,
        "needs_live_refresh": catalog_snapshot.due(),
        "today": ref_today.isoformat(),
    }


