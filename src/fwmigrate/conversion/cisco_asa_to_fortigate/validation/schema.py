"""FortiOS 7.4.6 schema and capability field validation."""

from __future__ import annotations

from ..models import ASAFGMigrationPlan, PlanningStatus, TargetAction
from ..target.capabilities import validate_name_against_capability


_SECTION_TO_CAP_TYPE = {
    "firewall address": "address",
    "firewall address6": "address6",
    "firewall addrgrp": "addrgrp",
    "firewall addrgrp6": "addrgrp6",
    "firewall service custom": "service",
    "firewall service group": "service_group",
    "firewall schedule onetime": "schedule_onetime",
    "firewall schedule recurring": "schedule_recurring",
    "firewall schedule group": "schedule_group",
    "system interface": "interface",
    "system zone": "zone",
    "router static": "static_route",
    "router static6": "static_route",
    "firewall policy": "policy",
    "firewall vip": "vip",
    "firewall ippool": "ippool",
    "firewall central-snat-map": "central_snat",
    "vpn ipsec phase1-interface": "phase1_interface",
    "vpn ipsec phase2-interface": "phase2_interface",
}


def validate_schema(plan: ASAFGMigrationPlan) -> list[str]:
    errors: list[str] = []
    for item in plan.items:
        if item.planning_status is not PlanningStatus.SUPPORTED:
            continue
        if item.target_action not in {TargetAction.CREATE, TargetAction.CONFIGURE}:
            continue
        cap_type = _SECTION_TO_CAP_TYPE.get(item.section)
        if not cap_type:
            errors.append(f"Unsupported target section '{item.section}' on item '{item.item_id}'")
            continue
        if not item.target_name:
            errors.append(f"Item '{item.item_id}' missing target_name")
            continue
        if cap_type not in {"policy", "central_snat", "static_route"}:
            ok, err = validate_name_against_capability(cap_type, item.target_name)
            if not ok:
                errors.append(f"Item '{item.item_id}': {err}")
        elif not item.target_name.isdigit():
            errors.append(f"Ordered item '{item.item_id}' in '{item.section}' requires numeric edit ID")
        settings = item.settings_dict()
        if cap_type == "policy":
            for req_key in ("srcintf", "dstintf", "srcaddr", "dstaddr", "action", "schedule", "service"):
                if req_key not in settings or not settings[req_key]:
                    errors.append(f"Policy '{item.item_id}' missing required setting '{req_key}'")
    return errors
