"""Lifecycle presentation formatters (web cards and Excel rows).

Evaluation logic lives in `fwmigrate.analysis.maintenance.lifecycle`.
"""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.maintenance.lifecycle import _EOS_SOON_DAYS

__all__ = [
    "build_cisco_asa_lifecycle_card",
    "build_cisco_asa_lifecycle_excel_rows",
    "build_fortigate_lifecycle_card",
    "build_fortigate_lifecycle_excel_rows",
    "build_paloalto_lifecycle_card",
    "build_paloalto_lifecycle_excel_rows",
]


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
        hw_eos_val = "Unknown (not verified)"
    else:
        hw_eos_val = "Unknown Model"

    last_fw = str(result.get("last_supported_firmware") or "Unknown")
    if last_fw == "Unknown":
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

    last_updated = str(result.get("last_successful_update") or "Unknown")
    compatible = str(result.get("latest_compatible_firmware") or "Unverified")
    recommended = str(result.get("recommended_firmware") or "Not verified")

    return [
        {"label": "Hardware Model", "value": str(result.get("model_display") or "Unknown")},
        {"label": "Hardware Status", "value": str(result.get("hw_status") or "unknown").replace("_", " ").title()},
        {"label": "Hardware End of Support (EOS)", "value": hw_eos_val},
        {"label": "Last Supported Firmware", "value": last_fw_val},
        {"label": "Current Firmware", "value": current_fw_val},
        {"label": "Latest Firmware in Branch", "value": latest_val},
        {"label": "Latest Compatible Patch", "value": compatible},
        {"label": "Recommended Firmware", "value": recommended},
        {"label": "Firmware Status", "value": str(result.get("branch_status") or "unknown").replace("_", " ").title()},
        {"label": "Catalog Updated", "value": str(result.get("snapshot_updated_at") or "Unknown")},
        {"label": "Data Freshness", "value": str(result.get("data_freshness") or "offline").title()},
        {"label": "Last Successful Update", "value": last_updated},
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
        subtitle = f"Model & FortiOS branch support status · Checking lifecycle catalog… ({snap_note})"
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
        "data_freshness": result.get("data_freshness", "offline"),
        "last_successful_update": result.get("last_successful_update"),
        "field_verification": result.get("field_verification", {}),
        "field_provenance": result.get("field_provenance", {}),
        "source_updates": result.get("source_updates", {}),
        "hardware_status": result.get("hw_status", "unknown"),
        "firmware_status": result.get("branch_status", "unknown"),
        "compatibility_status": "verified" if result.get("latest_compatible_firmware") else "unverified",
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
    compatible = str(result.get("latest_compatible_firmware") or "Unverified")
    recommended = str(result.get("recommended_firmware") or "Not verified")
    hardware_status = str(result.get("hardware_status") or "unknown").replace("_", " ").title()
    software_status = str(result.get("software_status") or "unknown").replace("_", " ").title()
    compatibility = str(result.get("firmware_compatibility_status") or "unverified").replace("_", " ").title()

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
        {"label": "Hardware Model", "value": str(result.get("hardware_model") or "Unknown")},
        {"label": "Hardware Status", "value": hardware_status},
        {"label": "Hardware End-of-Sale", "value": str(result.get("hardware_end_of_sale") or "Unknown")},
        {"label": "Hardware End-of-Life", "value": str(result.get("hardware_end_of_life") or "Unknown")},
        {"label": "Current PAN-OS", "value": current_val},
        {"label": "Software Support Status", "value": software_status},
        {"label": "Standard Support End", "value": str(result.get("standard_support_end") or "Unknown")},
        {"label": "Extended Support End", "value": str(result.get("extended_support_end") or "Unknown")},
        {"label": "Hardware-specific Support End", "value": str(result.get("hardware_specific_support_end") or "Not applicable")},
        {"label": "Latest Patch in Branch", "value": latest_val},
        {"label": "Global Latest Firmware", "value": str(result.get("global_latest_firmware") or "Unknown")},
        {"label": "Latest Compatible Patch", "value": compatible},
        {"label": "Firmware Compatibility", "value": compatibility},
        {"label": "Final Supported OS", "value": str(result.get("final_supported_os") or "Unverified")},
        {"label": "TAC Preferred Release", "value": str(result.get("preferred_release") or "Unverified")},
        {"label": "Support Entitlement", "value": str(result.get("support_entitlement") or "Unknown").title()},
        {"label": "Recommended Firmware", "value": recommended},
        {"label": "Catalog Updated", "value": str(result.get("snapshot_updated_at") or "Unknown")},
        {"label": "Data Freshness", "value": str(result.get("data_freshness") or "offline").title()},
        {"label": "Last Successful Update", "value": str(result.get("last_successful_update") or "Unknown")},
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
        subtitle = f"PAN-OS branch support & patch status · Checking lifecycle catalog… ({snap_note})"
    else:
        subtitle = f"PAN-OS branch support & patch status · Source: {source_label}"

    panos_version = str(result.get("panos_version") or "")
    return {
        "id": "pa_lifecycle_card",
        "vendor": "palo_alto",
        "title": "Lifecycle & Firmware",
        "subtitle": subtitle,
        "source_label": source_label,
        "data_freshness": result.get("data_freshness", "offline"),
        "source_updates": result.get("source_updates", {}),
        "last_successful_update": result.get("last_successful_update"),
        "hardware_status": result.get("hardware_status", "unknown"),
        "firmware_status": result.get("software_status", "unknown"),
        "compatibility_status": result.get("firmware_compatibility_status", "unverified"),
        "snapshot_updated_at": snapshot_updated_at,
        "needs_live_refresh": needs_live_refresh,
        "badge": badge,
        "rows": _paloalto_display_rows(result),
        "refresh_params": {
            "vendor": "palo_alto",
            "model": (str(result.get("hardware_model_canonical") or "")
                      if result.get("hardware_model_canonical") != "Unknown"
                      else (str(result.get("hardware_model") or "")
                            if result.get("hardware_model") != "Unknown" else "")),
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
        {"label": "Catalog Updated", "value": str(result.get("snapshot_updated_at") or "Unknown")},
        {"label": "Data Freshness", "value": str(result.get("data_freshness") or "offline").title()},
        {"label": "Last Successful Update", "value": str(result.get("last_successful_update") or "Unknown")},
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
        "needs_live_refresh": bool(result.get("needs_live_refresh")),
        "data_freshness": result.get("data_freshness", "offline"),
        "last_successful_update": result.get("last_successful_update"),
        "source_updates": result.get("source_updates", {}),
        "refresh_params": {"vendor": "cisco_asa", "version": str(result.get("asa_version") or ""),
                           "model": str(result.get("platform_hint") or "")},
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
