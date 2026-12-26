"""Safety validation fixed-point and deployment readiness gating for PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import replace

from ..models import ASAPAMigrationPlan, MigrationDecision, PlannedItem, ValidationStatus, stable_id
from .dependencies import propagate_dependency_blocks


def resolve_safety_fixed_point(
    items: tuple[PlannedItem, ...],
    decisions: tuple[MigrationDecision, ...],
) -> tuple[tuple[PlannedItem, ...], tuple[MigrationDecision, ...]]:
    propagated = propagate_dependency_blocks(items)
    out_decs = list(decisions)
    seen = {d.decision_id for d in out_decs}
    for it in propagated:
        if it.validation_status in {ValidationStatus.DEPENDENCY_BLOCKED, ValidationStatus.SEMANTIC_BLOCKED}:
            code = it.validation_status.value.upper()
            did = stable_id("dec", code, it.item_id)
            if did not in seen:
                seen.add(did)
                out_decs.append(
                    MigrationDecision(
                        decision_id=did,
                        code=code,
                        severity="blocker",
                        source_context=it.source_context,
                        source_reference=",".join(it.source_references),
                        affected_items=(it.item_id,),
                        reason="; ".join(it.reasons) or f"Blocked by {code}",
                        required_action="Resolve upstream blocker before PAN-OS deployment.",
                    )
                )
    return propagated, tuple(out_decs)
