"""NAT rule domain report projections consuming transformed NAT semantics."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.identity import report_scope_id
from ...relationships.ordering import effective_order_index, reported_effective_order, rule_positions


def project_nat_rules(context) -> Iterable[dict[str, Any]]:
    order_idx = effective_order_index(context.relationships.nat_order)
    derived_nat = {
        (item.source_path, item.name, item.source_order): item
        for item in context.transformations.nat
    }
    for rule, position in rule_positions(context.config.nat.rules):
        nat_sem = derived_nat.get((rule.source_path, rule.name, rule.source_order))
        yield {
            "name": rule.name,
            "scope": report_scope_id(rule),
            "rulebase_position": rule.rulebase_position,
            "position": position,
            "source_order": rule.source_order,
            "effective_order": reported_effective_order(rule, order_idx, "nat"),
            "source_translation_mode": nat_sem.source_translation_mode if nat_sem else None,
            "destination_translation_mode": nat_sem.destination_translation_mode if nat_sem else None,
            "translated_references": nat_sem.translated_references if nat_sem else (),
            "disabled": rule.disabled,
        }


__all__ = ["project_nat_rules"]
