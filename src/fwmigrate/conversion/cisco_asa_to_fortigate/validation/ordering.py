"""Rule ordering integrity validation for policies and central SNAT rules."""

from __future__ import annotations

from ..models import ASAFGMigrationPlan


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
