"""Lifecycle presentation formatters (web cards and Excel rows).

Evaluation logic lives in `fwmigrate.analysis.maintenance.lifecycle`; evaluation
symbols are re-exported here for compatibility.
"""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.maintenance.lifecycle import (  # noqa: F401
    _EOS_SOON_DAYS,
    clear_lifecycle_cache,
    derive_fortigate_model_from_serial,
    evaluate_cisco_asa_lifecycle,
    evaluate_fortigate_lifecycle,
    evaluate_paloalto_lifecycle,
    is_live_cache_warm,
    is_pa_live_cache_warm,
    normalize_fortigate_model,
)


def _fortigate_display_rows(result: dict[str, Any]) -> list[dict[str, str]]:
    hw_status = result.get("hw_status")
    hw_eos = result.get("hw_eos")
    if result.get("is_vm"):
        hw_eos_val = "N/A (Virtual Appliance)"
    elif hw_status == "eos" and hw_eos:
        hw_eos_val = f"{hw_eos} (Reached)"
    elif hw_status == "eos_soon" and hw_eos:
        hw_eos_val = f"{hw_eos} (Within {_EOS_SOON_DAYS}d)"
    elif hw_eos:
        hw_eos_val = str(hw_eos)
    elif result.get("model_known"):
        hw_eos_val = "Not Announced (Active)"
    else:
        hw_eos_val = "Unknown Model"

    last_fw = str(result.get("last_supported_firmware") or "Unknown")
    if last_fw.lower() == "active":
        last_fw_val = "Active (No Cap Announced)"
    elif last_fw == "Unknown":
        last_fw_val = "Unknown"
    elif result.get("last_supported_capped_eos"):
        last_fw_val = f"{last_fw} (Capped on EOS branch)"
    else:
        last_fw_val = last_fw

    fw_ver = str(result.get("firmware_version") or "Unknown")
    fw_branch = str(result.get("firmware_branch") or "Unknown")
    current_fw_val = f"{fw_ver} (Branch {fw_branch})" if fw_branch != "Unknown" else fw_ver

    latest = result.get("latest_in_branch")
    patch_status = result.get("patch_status")
    if patch_status == "up_to_date" and latest:
        latest_val = f"{latest} (Up to Date)"
    elif patch_status == "update_available" and latest:
        latest_val = f"{latest} (Upgrade Available)"
    elif latest:
        latest_val = str(latest)
    else:
        latest_val = "Unknown"

    branch_eoes = result.get("branch_eoes") or "Unknown"
    branch_eos = result.get("branch_eos")
    branch_status = result.get("branch_status")
    if branch_status == "eos" and branch_eos:
        branch_eos_val = f"{branch_eos} (End of Support)"
    elif branch_status == "eoes" and branch_eos:
        branch_eos_val = f"{branch_eos} (Engineering Support Ended)"
    elif branch_eos:
        branch_eos_val = str(branch_eos)
    else:
        branch_eos_val = "Unknown"

    return [
        {"label": "Hardware Model", "value": str(result.get("model_display") or "Unknown")},
        {"label": "Hardware End of Support (EOS)", "value": hw_eos_val},
        {"label": "Last Supported Firmware", "value": last_fw_val},
        {"label": "Current Firmware", "value": current_fw_val},
        {"label": "Latest Firmware in Branch", "value": latest_val},
        {"label": "Branch End of Engineering Support (EOES)", "value": str(branch_eoes)},
        {"label": "Branch End of Support (EOS)", "value": branch_eos_val},
    ]


def build_fortigate_lifecycle_card(result: dict[str, Any]) -> dict[str, Any]:
    """Build the JSON-serializable Lifecycle & Firmware card for FortiGate web previews."""
    badge: dict[str, str] = {
        "id": "fg_lifecycle_badge",
        "text": str(result.get("badge_text") or "Lifecycle Unknown"),
        "variant": str(result.get("badge_variant") or "muted"),
    }
    source_label = str(result.get("source_label") or "Offline snapshot")
    snapshot_updated_at = str(result.get("snapshot_updated_at") or "")
    needs_live_refresh = bool(result.get("needs_live_refresh"))

    if needs_live_refresh:
        snap_note = f"showing snapshot {snapshot_updated_at}" if snapshot_updated_at else "showing snapshot"
        subtitle = f"Model & FortiOS branch support status · Fetching live data… ({snap_note})"
    else:
        subtitle = f"Model & FortiOS branch support status · Source: {source_label}"

    model_canonical = str(result.get("model_canonical") or "")
    firmware_version = str(result.get("firmware_version") or "")
    return {
        "id": "fg_lifecycle_card",
        "vendor": "fortigate",
        "title": "Lifecycle & Firmware",
        "subtitle": subtitle,
        "source_label": source_label,
        "snapshot_updated_at": snapshot_updated_at,
        "needs_live_refresh": needs_live_refresh,
        "badge": badge,
        "rows": _fortigate_display_rows(result),
        "refresh_params": {
            "vendor": "fortigate",
            "model": model_canonical if model_canonical and model_canonical != "Unknown" else "",
            "firmware": firmware_version if firmware_version and firmware_version != "Unknown" else "",
        },
    }


def build_fortigate_lifecycle_excel_rows(result: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    """Build (label, value) pairs for the FortiGate Excel Summary sheet."""
    return (
        ("Lifecycle Status", str(result.get("badge_text") or "Lifecycle Unknown")),
        *((row["label"], row["value"]) for row in _fortigate_display_rows(result)),
        ("Lifecycle Data Source", str(result.get("source_label") or "Offline snapshot")),
    )


def _paloalto_display_rows(result: dict[str, Any]) -> list[dict[str, str]]:
    ver = str(result.get("panos_version") or "Unknown")
    branch = str(result.get("panos_branch") or "Unknown")
    if branch != "Unknown" and not result.get("is_exact_version", True):
        current_val = f"{ver} (Branch {branch} · XML schema version)"
    elif branch != "Unknown":
        current_val = f"{ver} (Branch {branch})"
    else:
        current_val = ver

    latest = result.get("latest_in_branch")
    patch_status = result.get("patch_status")
    if patch_status == "up_to_date" and latest:
        latest_val = f"{latest} (Up to Date)"
    elif patch_status == "update_available" and latest:
        latest_val = f"{latest} (Upgrade Available)"
    elif latest:
        latest_val = str(latest)
    else:
        latest_val = "Unknown"

    latest_date = str(result.get("latest_date") or "Unknown")

    branch_eos = result.get("branch_eos")
    branch_status = result.get("branch_status")
    if branch_status == "eos" and branch_eos:
        branch_eos_val = f"{branch_eos} (End of Life)"
    elif branch_status == "eos_soon" and branch_eos:
        branch_eos_val = f"{branch_eos} (Within {_EOS_SOON_DAYS}d)"
    elif branch_eos:
        branch_eos_val = str(branch_eos)
    else:
        branch_eos_val = "Unknown"

    return [
        {"label": "Current PAN-OS", "value": current_val},
        {"label": "Latest Patch in Branch", "value": latest_val},
        {"label": "Latest Release Date", "value": latest_date},
        {"label": "Branch End of Life (EOL)", "value": branch_eos_val},
    ]


def build_paloalto_lifecycle_card(result: dict[str, Any]) -> dict[str, Any]:
    """Build the JSON-serializable PAN-OS Firmware card for Palo Alto web previews."""
    badge: dict[str, str] = {
        "id": "pa_lifecycle_badge",
        "text": str(result.get("badge_text") or "PAN-OS Lifecycle Unknown"),
        "variant": str(result.get("badge_variant") or "muted"),
    }
    source_label = str(result.get("source_label") or "Offline snapshot")
    snapshot_updated_at = str(result.get("snapshot_updated_at") or "")
    needs_live_refresh = bool(result.get("needs_live_refresh"))

    if needs_live_refresh:
        snap_note = f"showing snapshot {snapshot_updated_at}" if snapshot_updated_at else "showing snapshot"
        subtitle = f"PAN-OS branch support & patch status · Fetching live data… ({snap_note})"
    else:
        subtitle = f"PAN-OS branch support & patch status · Source: {source_label}"

    panos_version = str(result.get("panos_version") or "")
    return {
        "id": "pa_lifecycle_card",
        "vendor": "palo_alto",
        "title": "PAN-OS Firmware",
        "subtitle": subtitle,
        "source_label": source_label,
        "snapshot_updated_at": snapshot_updated_at,
        "needs_live_refresh": needs_live_refresh,
        "badge": badge,
        "rows": _paloalto_display_rows(result),
        "refresh_params": {
            "vendor": "palo_alto",
            "version": panos_version if panos_version and panos_version != "Unknown" else "",
            "exact": bool(result.get("is_exact_version", True)),
        },
    }


def build_paloalto_lifecycle_excel_rows(result: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    """Build (label, value) pairs for the PAN-OS Excel Summary sheet."""
    return (
        ("Lifecycle Status", str(result.get("badge_text") or "PAN-OS Lifecycle Unknown")),
        *((row["label"], row["value"]) for row in _paloalto_display_rows(result)),
        ("Lifecycle Data Source", str(result.get("source_label") or "Offline snapshot")),
    )


def _asa_display_rows(result: dict[str, Any]) -> list[dict[str, str]]:
    ver = str(result.get("asa_version") or "Unknown")
    branch = str(result.get("asa_branch") or "Unknown")
    current_val = f"{ver} (Branch {branch})" if branch != "Unknown" else ver

    latest = result.get("latest_in_branch")
    patch_status = result.get("patch_status")
    if patch_status == "up_to_date" and latest:
        latest_val = f"{latest} (Up to Date)"
    elif patch_status == "update_available" and latest:
        latest_val = f"{latest} (Upgrade Available)"
    elif latest:
        latest_val = str(latest)
    else:
        latest_val = "Unknown"

    branch_eos = result.get("branch_eos")
    branch_status = result.get("branch_status")
    if branch_status == "eos" and branch_eos:
        branch_eos_val = f"{branch_eos} (End of Life)"
    elif branch_status == "eos_soon" and branch_eos:
        branch_eos_val = f"{branch_eos} (Within {_EOS_SOON_DAYS}d)"
    elif branch_eos:
        branch_eos_val = str(branch_eos)
    else:
        branch_eos_val = "Unknown"

    return [
        {"label": "Current ASA Software", "value": current_val},
        {"label": "Hardware / Platform", "value": str(result.get("platform_hint") or "Unknown")},
        {"label": "Latest Release in Branch", "value": latest_val},
        {"label": "Branch End of Life (EOL)", "value": branch_eos_val},
    ]


def build_cisco_asa_lifecycle_card(result: dict[str, Any]) -> dict[str, Any]:
    """Build the JSON-serializable Cisco ASA Lifecycle card for web previews."""
    source_label = str(result.get("source_label") or "Offline snapshot")
    return {
        "id": "asa_lifecycle_card",
        "vendor": "cisco_asa",
        "title": "Cisco ASA Software",
        "subtitle": f"ASA branch support & release status · Source: {source_label}",
        "source_label": source_label,
        "snapshot_updated_at": str(result.get("snapshot_updated_at") or ""),
        "needs_live_refresh": False,
        "badge": {
            "id": "asa_lifecycle_badge",
            "text": str(result.get("badge_text") or "ASA Lifecycle Unknown"),
            "variant": str(result.get("badge_variant") or "muted"),
        },
        "rows": _asa_display_rows(result),
    }


def build_cisco_asa_lifecycle_excel_rows(result: dict[str, Any]) -> tuple[tuple[str, str], ...]:
    """Build (label, value) pairs for the Cisco ASA Excel Summary sheet."""
    return (
        ("Lifecycle Status", str(result.get("badge_text") or "ASA Lifecycle Unknown")),
        *((row["label"], row["value"]) for row in _asa_display_rows(result)),
        ("Lifecycle Data Source", str(result.get("source_label") or "Offline snapshot")),
    )
