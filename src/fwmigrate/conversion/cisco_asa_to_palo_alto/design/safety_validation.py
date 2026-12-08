"""Safety validation fixed-point and deployment readiness gating for PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import replace

from ..models import ASAPAMigrationPlan, MigrationDecision, PlannedItem, PlanningStatus, ValidationStatus, stable_id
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


def evaluate_deployment_readiness(plan: ASAPAMigrationPlan) -> ASAPAMigrationPlan:
    blockers: list[str] = []
    if plan.scope is None or plan.scope.blocked:
        blockers.append("Source ASA scope is blocked or incomplete.")
    req = plan.target_requirements or {}
    if not req.get("snapshot_present"):
        blockers.append("Target PAN-OS snapshot is missing (TARGET_SNAPSHOT_REQUIRED).")
    if not req.get("satisfied"):
        for b in req.get("blockers", ()):
            blockers.append(str(b))
    for d in plan.decisions:
        if d.severity == "blocker" and not d.resolved:
            blockers.append(f"{d.code}: {d.reason}")
    for it in plan.items:
        if it.planning_status is not PlanningStatus.SUPPORTED:
            blockers.append(f"Item '{it.item_id}' planning_status={it.planning_status.value}")
        elif it.validation_status is not ValidationStatus.VERIFIED:
            blockers.append(f"Item '{it.item_id}' validation_status={it.validation_status.value}")
        elif it.metadata_dict().get("missing_secret"):
            blockers.append(f"Item '{it.item_id}' missing secret credential (MANUAL_PSK_REQUIRED)")
    deduped = tuple(dict.fromkeys(blockers))
    return replace(plan, deployment_ready=len(deduped) == 0, deployment_blockers=deduped)
