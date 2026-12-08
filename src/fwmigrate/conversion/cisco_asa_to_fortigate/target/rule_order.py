"""Rule ordering, insertion anchor, and existing target rule overlap checks."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from .snapshot import FortiGateTargetSnapshot


@dataclass(frozen=True, slots=True)
class RuleOrderRecord:
    item_id: str
    source_rule_identity: str
    source_rule_order: int
    target_rule_id: str
    target_rule_order: int
    insertion_anchor: str  # "append_empty_table" | "before:<id>" | "blocked_populated"


def validate_target_rule_ordering(
    items: tuple[PlannedItem, ...],
    snapshot: FortiGateTargetSnapshot | None,
    target_vdom: str,
) -> tuple[tuple[PlannedItem, ...], tuple[RuleOrderRecord, ...], tuple[MigrationDecision, ...]]:
    """Assign deterministic target rule IDs and verify insertion safety against existing rules."""
    decisions: list[MigrationDecision] = []
    order_records: list[RuleOrderRecord] = []

    ordered_families = {
        "policy": "firewall policy",
        "central_snat": "firewall central-snat-map",
    }

    existing_by_section: dict[str, list[Any]] = {}
    if snapshot is not None:
        for fam, sec in ordered_families.items():
            existing_by_section[sec] = list(snapshot.objects_in(sec, target_vdom))

    counters = {fam: 1 for fam in ordered_families}
    updated: list[PlannedItem] = []

    for item in items:
        if item.family not in ordered_families:
            updated.append(item)
            continue

        sec = ordered_families[item.family]
        rule_order = counters[item.family]
        counters[item.family] += 1

        if item.planning_status is not PlanningStatus.SUPPORTED or item.validation_status in {
            ValidationStatus.BLOCKED,
            ValidationStatus.CONFLICT,
            ValidationStatus.DEPENDENCY_BLOCKED,
            ValidationStatus.SEMANTIC_BLOCKED,
        }:
            updated.append(item)
            continue

        existing_rules = existing_by_section.get(sec, [])
        if snapshot is not None and existing_rules and item.target_action is not TargetAction.REUSE:
            code = "POLICY_ORDER_CONFLICT" if item.family == "policy" else "NAT_PRECEDENCE_CONFLICT"
            reason = (
                f"Target '{sec}' in VDOM '{target_vdom}' already contains {len(existing_rules)} rule(s); "
                "automated insertion without verified anchor/shadowing proof is blocked."
            )
            decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "rule-order", item.item_id, sec),
                    code=code,
                    severity="blocker",
                    source_context=item.source_context,
                    source_reference=",".join(item.source_references),
                    affected_items=(item.item_id,),
                    reason=reason,
                    required_action="Empty the target rule table or verify explicit rule insertion anchor.",
                )
            )
            updated.append(
                replace(
                    item,
                    validation_status=ValidationStatus.BLOCKED,
                    decision_codes=tuple(dict.fromkeys((*item.decision_codes, code))),
                    reasons=tuple(dict.fromkeys((*item.reasons, reason))),
                )
            )
            continue

        anchor = "unverified_no_snapshot" if snapshot is None else "append_empty_table"
        order_records.append(
            RuleOrderRecord(
                item_id=item.item_id,
                source_rule_identity=",".join(item.source_references),
                source_rule_order=item.source_order if item.source_order is not None else rule_order,
                target_rule_id=str(item.target_name or rule_order),
                target_rule_order=rule_order,
                insertion_anchor=anchor,
            )
        )
        updated.append(
            replace(
                item,
                metadata=(
                    *item.metadata,
                    ("target_rule_order", rule_order),
                    ("insertion_anchor", anchor),
                ),
            )
        )

    return tuple(updated), tuple(order_records), tuple(decisions)
