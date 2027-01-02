"""Firewall policy domain report projections."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ..common.evidence import format_review_reasons
from ..common.identity import report_scope_id
from ...relationships.ordering import effective_order_index, reported_effective_order, rule_positions


def project_security_policies(context) -> Iterable[dict[str, Any]]:
    order_idx = effective_order_index(context.relationships.policy_order)
    for rule, position in rule_positions(context.config.firewall.security_rules):
        yield {
            "name": rule.name,
            "scope": report_scope_id(rule),
            "rulebase_position": rule.rulebase_position,
            "position": position,
            "source_order": rule.source_order,
            "effective_order": reported_effective_order(rule, order_idx, "security"),
            "action": rule.action,
            "disabled": rule.disabled,
            "from_zones": tuple(rule.from_zones or ()),
            "to_zones": tuple(rule.to_zones or ()),
            "source": tuple(rule.source or ()),
            "destination": tuple(rule.destination or ()),
            "application": tuple(rule.application or ()),
            "service": tuple(rule.service or ()),
            "review": format_review_reasons(context, rule),
        }


__all__ = ["project_security_policies"]
