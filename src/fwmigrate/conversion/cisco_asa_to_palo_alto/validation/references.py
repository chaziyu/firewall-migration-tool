"""Reference integrity and rule ordering validation for PAN-OS 11.1."""

from __future__ import annotations

from ..design.dependencies import topological_order_items
from ..models import ASAPAMigrationPlan, PlanningStatus, TargetAction, ValidationStatus


def validate_references_and_ordering(plan: ASAPAMigrationPlan) -> tuple[list[str], list[str]]:
    ref_errors: list[str] = []
    order_errors: list[str] = []
    by_id = {it.item_id: it for it in plan.items}
    try:
        topological_order_items(plan.items)
    except ValueError as exc:
        ref_errors.append(str(exc))

    for item in plan.items:
        for dep in item.dependencies:
            if dep not in by_id:
                ref_errors.append(f"Item '{item.item_id}' references missing '{dep}'")
            elif item.is_deployable_action:
                d = by_id[dep]
                if d.planning_status is not PlanningStatus.SUPPORTED or (
                    d.target_action in {TargetAction.CREATE, TargetAction.CONFIGURE} and d.validation_status is not ValidationStatus.VERIFIED
                ):
                    ref_errors.append(f"Deployable item '{item.item_id}' depends on blocked/unverified '{dep}'")

    for sec in ("security-rule", "nat-rule"):
        orders = [it.source_order for it in plan.items if it.section == sec and it.source_order is not None]
        for i in range(1, len(orders)):
            if orders[i] < orders[i - 1]:
                order_errors.append(f"Non-monotonic source_order in '{sec}': {orders[i]} < {orders[i - 1]}")
    return ref_errors, order_errors
