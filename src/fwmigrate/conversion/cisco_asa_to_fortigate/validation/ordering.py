"""Rule ordering integrity validation and deterministic offline numbering."""

from __future__ import annotations

from dataclasses import replace

from ..models import ASAFGMigrationPlan, PlannedItem, PlanningStatus, ValidationStatus


def assign_offline_rule_order(
    items: tuple[PlannedItem, ...],
) -> tuple[PlannedItem, ...]:
    """Assign deterministic independent rule ordering metadata for policy and central-snat rules."""
    ordered_families = ("policy", "central_snat")
    counters = {fam: 1 for fam in ordered_families}
    updated: list[PlannedItem] = []

    for item in items:
        if item.family not in counters:
            updated.append(item)
            continue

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

        updated.append(
            replace(
                item,
                metadata=(
                    *item.metadata,
                    ("target_rule_order", rule_order),
                    ("insertion_anchor", "offline_export"),
                ),
            )
        )
    return tuple(updated)


def validate_ordering(plan: ASAFGMigrationPlan) -> list[str]:
    errors: list[str] = []
    for section in ("firewall policy", "firewall central-snat-map"):
        rules = [it for it in plan.items if it.section == section and it.source_order is not None]
        seen_orders: list[int] = []
        for r in rules:
            assert r.source_order is not None
            if seen_orders and r.source_order < seen_orders[-1]:
                errors.append(f"Non-monotonic source_order in '{section}': {r.source_order} after {seen_orders[-1]}")
            seen_orders.append(r.source_order)
    return errors
