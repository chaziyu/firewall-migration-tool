"""Authoritative backend migration recommendations, naming rules, and status resolution."""

from __future__ import annotations

import re
from typing import Any

TARGET_VENDOR_BY_PAIR: dict[str, str] = {
    "fortigate_to_palo_alto": "palo_alto",
    "fortigate_to_cisco_asa": "cisco_asa",
    "fortigate_to_juniper_srx": "juniper_srx",
    "fortigate_to_checkpoint": "checkpoint",
    "palo_alto_to_fortigate": "fortigate",
    "palo_alto_to_juniper_srx": "juniper_srx",
    "palo_alto_to_cisco_asa": "cisco_asa",
    "palo_alto_to_checkpoint": "checkpoint",
    "palo_alto_to_cisco_ftd": "cisco_ftd",
    "cisco_asa_to_fortigate": "fortigate",
    "cisco_asa_to_palo_alto": "palo_alto",
    "cisco_asa_to_cisco_ftd": "cisco_ftd",
    "checkpoint_to_palo_alto": "palo_alto",
    "checkpoint_to_fortigate": "fortigate",
}


def extract_port_number(text: str) -> int | None:
    slash_match = re.search(r"/(\d+)(?:\.\d+)?$", text)
    if slash_match:
        return int(slash_match.group(1))
    trailing_match = re.search(r"(\d+)$", text)
    if trailing_match:
        return int(trailing_match.group(1))
    return None


def suggest_interface_name(
    target_vendor: str,
    source_text: str,
    fallback_index: int,
    used: set[str],
) -> str:
    """Suggest a unique, vendor-valid target interface name."""
    port_num = extract_port_number(source_text)
    candidate_index = port_num if port_num is not None else fallback_index + 1

    def format_for_vendor(idx: int) -> str:
        if target_vendor == "palo_alto":
            return f"ethernet1/{max(1, idx)}"
        if target_vendor == "fortigate":
            return f"port{max(1, idx)}"
        if target_vendor == "juniper_srx":
            return f"ge-0/0/{max(0, idx - 1)}"
        if target_vendor == "cisco_asa":
            return f"GigabitEthernet0/{max(0, idx - 1)}"
        return f"eth{max(0, idx - 1)}"

    candidate = format_for_vendor(candidate_index)
    while candidate in used:
        candidate_index += 1
        candidate = format_for_vendor(candidate_index)
    used.add(candidate)
    return candidate


def sanitize_zone_name(raw: str, fallback_index: int) -> str:
    """Sanitize a source zone/interface name into a vendor-safe zone identifier."""
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "_", raw.strip()).strip("_")[:63]
    return cleaned or f"zone_{fallback_index + 1}"


def detect_field_role(key: str, target_field: str | None = None, label: str | None = None) -> str:
    tf = (target_field or "").lower()
    key_lower = key.lower()
    label_lower = (label or "").lower()

    if tf == "unit" or key_lower.endswith(".unit") or key_lower == "unit":
        return "unit"
    if tf == "security_level" or key_lower.endswith(".security_level") or key_lower == "security_level":
        return "security_level"
    if tf == "nameif" or key_lower.endswith(".nameif") or key_lower == "nameif":
        return "nameif"
    if (
        tf in {"target_zone", "zone"}
        or key_lower.endswith(":target_zone")
        or key_lower.endswith(".target_zone")
        or key_lower.endswith(".zone")
        or key_lower.startswith(("zones.", "zone_mapping.", "interface_zones."))
        or "target_zone" in key_lower
        or "zone" in label_lower
    ):
        return "target_zone"
    if (
        tf in {"target_interface", "interface"}
        or key_lower.endswith(":target_interface")
        or key_lower.endswith(".target_interface")
        or key_lower.endswith(".interface")
        or key_lower.startswith(("interfaces.", "interface_mapping."))
        or "target_interface" in key_lower
        or "interface" in label_lower
    ):
        return "target_interface"
    return "value"


def suggest_field_default(
    pair_id: str,
    field: dict[str, Any],
    index: int,
    used_interfaces: set[str],
) -> str:
    """Compute an authoritative default value for an unresolved migration match field."""
    choices = field.get("choices")
    if isinstance(choices, list) and choices:
        # Multiple choices may represent distinct domains, contexts or scopes.
        # Do not select one solely because it appears first.
        return str(choices[0]) if len(choices) == 1 else ""

    key = str(field.get("key") or "")
    label = str(field.get("label") or "")
    key_lower = key.lower()
    label_lower = label.lower()
    target_vendor = TARGET_VENDOR_BY_PAIR.get(pair_id, "")
    role = str(field.get("fieldRole") or detect_field_role(key, None, label))
    base_source = str(field.get("sourceName") or label.split("(")[0].strip())

    if role == "unit":
        return "0"
    if role == "security_level":
        combined = f"{base_source} {label_lower}"
        if re.search(r"wan|outside|untrust|ext", combined, re.IGNORECASE):
            return "0"
        if re.search(r"lan|inside|trust|internal", combined, re.IGNORECASE):
            return "100"
        return "50"
    if role == "nameif":
        clean = re.sub(r"[^a-zA-Z0-9_-]", "_", base_source).strip("_")[:48]
        return clean or f"if_{index + 1}"
    if role == "target_zone":
        return sanitize_zone_name(base_source, index)
    if role == "target_interface":
        return suggest_interface_name(target_vendor, base_source or key, index, used_interfaces)
    if "virtual_router" in key_lower or key_lower.endswith(".router") or key_lower == "router":
        return "default"
    if key_lower == "vsys" or key_lower.endswith(":vsys") or '"vsys"' in key_lower or "(vsys)" in label_lower:
        return "vsys1"
    if key_lower == "vdom":
        return "root"
    if key_lower == "routing_table":
        return "inet.0"
    if key_lower in {"timezone", "target_timezone"}:
        return "UTC"
    return ""


def apply_vendor_auto_fill_defaults(pair_id: str, fields: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Populate missing match field values with authoritative backend defaults."""
    used_interfaces: set[str] = set()
    for field in fields:
        val = str(field.get("value") or "").strip()
        if field.get("fieldRole") == "target_interface" and val:
            used_interfaces.add(val)

    result: list[dict[str, Any]] = []
    for index, field in enumerate(fields):
        val = str(field.get("value") or "").strip()
        if val:
            result.append(dict(field))
            continue
        suggested = suggest_field_default(pair_id, field, index, used_interfaces)
        if not suggested:
            result.append(dict(field))
            continue
        updated = dict(field)
        updated["value"] = suggested
        updated["autoFilled"] = True
        updated["suggestionReason"] = (
            "Only available choice; confirm scope and ownership."
            if isinstance(field.get("choices"), list) and len(field["choices"]) == 1
            else "Vendor-conventional suggestion, not verified against target hardware or policy behavior."
        )
        result.append(updated)
    return result


def expand_disposition_selection(items: list[dict[str, Any]]) -> list[str]:
    """Expand eligible migration plan items while enforcing dependency and approval-group closure."""
    by_key = {str(item.get("key") or ""): item for item in items if item.get("key")}
    groups: dict[str, list[str]] = {}
    for item in items:
        group = item.get("approval_group")
        key = item.get("key")
        if group and key:
            groups.setdefault(str(group), []).append(str(key))

    eligible: set[str] = set()
    visiting: set[str] = set()

    def add(key: str) -> bool:
        if key in eligible:
            return True
        if key in visiting:
            return False
        item = by_key.get(key)
        if not item:
            return False
        disp = str(item.get("render_disposition") or "")
        blockers = item.get("blockers") or []
        if disp not in {"CREATE", "CONFIGURE", "REUSE"} or len(blockers) > 0:
            return False
        visiting.add(key)
        deps_ok = all(add(str(dep)) for dep in (item.get("dependencies") or []))
        visiting.remove(key)
        if not deps_ok:
            return False
        eligible.add(key)
        group = item.get("approval_group")
        if group:
            for sibling in groups.get(str(group), []):
                add(sibling)
        return True

    for item in items:
        key = item.get("key")
        if key:
            add(str(key))
    return [str(item["key"]) for item in items if item.get("key") and str(item["key"]) in eligible]


def resolve_conversion_status(
    plan_status: str | None,
    converted_total: int,
    excluded_count: int,
) -> tuple[str, str]:
    """Resolve authoritative conversion status and display label."""
    if excluded_count > 0 or (plan_status and plan_status not in {"READY", "READY_NO_CHANGES"}):
        return "PARTIAL", "Partial candidate — review exclusions"
    if plan_status == "READY_NO_CHANGES" or converted_total == 0:
        return "NO_CHANGES", "No exportable changes"
    return "READY", "Candidate generated — device validation pending"
