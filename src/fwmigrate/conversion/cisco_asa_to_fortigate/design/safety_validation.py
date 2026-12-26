"""Fail-closed safety validation fixed-point and deployment readiness gating."""

from __future__ import annotations

from dataclasses import replace

from ..models import (
    ASAFGMigrationPlan,
    MigrationDecision,
    PlannedItem,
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
