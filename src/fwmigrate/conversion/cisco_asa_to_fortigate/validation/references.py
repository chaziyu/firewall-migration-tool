"""Reference integrity and dependency closure validation."""

from __future__ import annotations

from ..design.dependencies import topological_order_items
from ..models import ASAFGMigrationPlan, PlanningStatus, TargetAction, ValidationStatus


def validate_references(plan: ASAFGMigrationPlan) -> list[str]:
    errors: list[str] = []
    by_id = {it.item_id: it for it in plan.items}
    try:
        topological_order_items(plan.items)
    except ValueError as exc:
        errors.append(str(exc))

    for item in plan.items:
        for dep in item.dependencies:
            if dep not in by_id:
                errors.append(f"Item '{item.item_id}' references missing dependency '{dep}'")
            elif item.is_deployable_action:
                dep_item = by_id[dep]
                if dep_item.planning_status is not PlanningStatus.SUPPORTED or (
                    dep_item.target_action in {TargetAction.CREATE, TargetAction.CONFIGURE}
                    and dep_item.validation_status is not ValidationStatus.VERIFIED
                ):
                    errors.append(f"Deployable item '{item.item_id}' depends on unverified/blocked '{dep}'")
    return errors
