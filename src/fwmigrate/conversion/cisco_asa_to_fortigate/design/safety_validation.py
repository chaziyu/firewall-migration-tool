"""Fail-closed safety validation fixed-point and deployment readiness gating."""

from __future__ import annotations

from dataclasses import replace

from ..models import (
    ASAFGMigrationPlan,
    MigrationDecision,
    PlannedItem,
    PlanningStatus,
    TargetAction,
    ValidationStatus,
    stable_id,
)
from .dependencies import propagate_dependency_blocks


def resolve_safety_fixed_point(
    items: tuple[PlannedItem, ...],
    decisions: tuple[MigrationDecision, ...],
) -> tuple[tuple[PlannedItem, ...], tuple[MigrationDecision, ...]]:
    """Run monotonic dependency & semantic block propagation to fixed point."""
    propagated = propagate_dependency_blocks(items)
    new_decisions = list(decisions)
    existing_ids = {d.decision_id for d in new_decisions}

    for item in propagated:
        if item.validation_status in {ValidationStatus.DEPENDENCY_BLOCKED, ValidationStatus.SEMANTIC_BLOCKED}:
            code = item.validation_status.value.upper()
            dec_id = stable_id("dec", code, item.item_id)
            if dec_id not in existing_ids:
                existing_ids.add(dec_id)
                new_decisions.append(
                    MigrationDecision(
                        decision_id=dec_id,
                        code=code,
                        severity="blocker",
                        source_context=item.source_context,
                        source_reference=",".join(item.source_references),
                        affected_items=(item.item_id,),
                        reason="; ".join(item.reasons) or f"Item blocked by {code}.",
                        required_action="Resolve upstream blocker before deployment.",
                    )
                )

    return propagated, tuple(new_decisions)


def evaluate_deployment_readiness(plan: ASAFGMigrationPlan) -> ASAFGMigrationPlan:
    """Compute deployability from verified target state, requirements, secrets, and blocks."""
    blockers: list[str] = []

    if plan.scope is None or plan.scope.blocked:
        blockers.append("Source scope is blocked or incomplete.")

    req = plan.target_requirements or {}
    if not req.get("snapshot_present"):
        blockers.append("Target snapshot is missing (TARGET_SNAPSHOT_REQUIRED).")
    if not req.get("satisfied"):
        for b in req.get("blockers", ()):
            blockers.append(str(b))

    for decision in plan.decisions:
        if decision.severity == "blocker" and not decision.resolved:
            blockers.append(f"{decision.code}: {decision.reason}")

    for item in plan.items:
        if item.planning_status is not PlanningStatus.SUPPORTED:
            blockers.append(f"Item '{item.item_id}' has planning_status={item.planning_status.value}")
        elif item.validation_status is not ValidationStatus.VERIFIED:
            blockers.append(f"Item '{item.item_id}' has validation_status={item.validation_status.value}")
        elif item.metadata_dict().get("missing_secret"):
            blockers.append(f"Item '{item.item_id}' requires missing secret credential (MANUAL_PSK_REQUIRED).")

    has_actionable = any(
        item.target_action in {TargetAction.CREATE, TargetAction.CONFIGURE}
        for item in plan.items
    )
    if not plan.items and not has_actionable:
        # Empty plan with no blockers is trivially no-op, still keep explicit check
        pass

    deduped = tuple(dict.fromkeys(blockers))
    return replace(
        plan,
        deployment_ready=len(deduped) == 0,
        deployment_blockers=deduped,
    )
