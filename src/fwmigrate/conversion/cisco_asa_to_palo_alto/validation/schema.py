"""PAN-OS 11.1 schema and capability validation."""

from __future__ import annotations

from ..models import ASAPAMigrationPlan, PlanningStatus, TargetAction
from ..target.capabilities import PANOS_11_1_CAPABILITIES, validate_name_against_capability


def validate_schema(plan: ASAPAMigrationPlan) -> list[str]:
    errors: list[str] = []
    sec_to_cap = {cap.section: cap.object_type for cap in PANOS_11_1_CAPABILITIES.values()}
    for item in plan.items:
        if item.planning_status is not PlanningStatus.SUPPORTED or item.target_action not in {TargetAction.CREATE, TargetAction.CONFIGURE}:
            continue
        cap_type = sec_to_cap.get(item.section)
        if not cap_type:
            errors.append(f"Unsupported PAN-OS section '{item.section}' on '{item.item_id}'")
            continue
        if not item.target_name:
            errors.append(f"Item '{item.item_id}' missing target_name")
            continue
        ok, err = validate_name_against_capability(cap_type, item.target_name)
        if not ok:
            errors.append(f"Item '{item.item_id}': {err}")
    return errors
