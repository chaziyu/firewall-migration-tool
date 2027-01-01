"""Firewall rulebase identity and Panorama conflict validation rules."""

from __future__ import annotations

from typing import Any

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ..collector import PANValidationCollector
from ..common.identity import check_duplicate_names, group_by_name, scope_key
from ..context import PANValidationContext


def validate_firewall(context: PANValidationContext, collector: PANValidationCollector) -> None:
    fw = context.config.firewall
    for family, items in (
        ("default-security-rule", fw.default_security_rules),
        ("qos-rule", fw.qos_rules),
        ("decryption-rule", fw.decryption_rules),
        ("tunnel-inspect-rule", fw.tunnel_inspect_rules),
        ("app-override-rule", fw.app_override_rules),
        ("authentication-rule", fw.authentication_rules),
        ("dos-rule", fw.dos_rules),
    ):
        check_duplicate_names(collector, family, items)

    seen_security_rules: dict[tuple[str, str | None, str | None], Any] = {}
    for rule in fw.security_rules:
        name = getattr(rule, "name", None)
        if not name:
            continue
        identity = (scope_key(rule), rule.rulebase_position, name)
        if identity in seen_security_rules:
            collector.add(
                "error",
                "identity",
                f"duplicate security rule name {name!r} in the same scope and rulebase",
                rule,
                "name",
                code="PAN_DUPLICATE_OBJECT",
                object_type="policy",
            )
        else:
            seen_security_rules[identity] = rule

    device_group_ancestors = context.relationships.scope_hierarchy.ancestors
    for name, rules in group_by_name(fw.security_rules).items():
        device_group_rules = [
            rule for rule in rules if rule.scope is not None and rule.scope.kind == "device-group"
        ]
        for index, left in enumerate(device_group_rules):
            left_id = pan_scope_identity(left.scope)
            for right in device_group_rules[index + 1 :]:
                right_id = pan_scope_identity(right.scope)
                if left_id == right_id:
                    continue
                left_is_ancestor = left_id in device_group_ancestors.get(right_id, ())
                right_is_ancestor = right_id in device_group_ancestors.get(left_id, ())
                if not left_is_ancestor and not right_is_ancestor:
                    continue
                descendant = right if left_is_ancestor else left
                ancestor = left if left_is_ancestor else right
                collector.add(
                    "error",
                    "identity",
                    (
                        f"security rule name {name!r} conflicts across Panorama device-group hierarchy: "
                        f"{ancestor.scope.name!r} and descendant {descendant.scope.name!r}"
                    ),
                    descendant,
                    "name",
                    code="PAN_SCOPE_CONFLICT",
                    object_type="policy",
                    evidence=f"{ancestor.scope.name} -> {descendant.scope.name}",
                )


__all__ = ["validate_firewall"]
