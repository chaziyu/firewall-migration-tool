"""PAN-OS NAT rulebase ordering."""

from __future__ import annotations

from dataclasses import replace

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..scopes import PANDeviceGroupHierarchy
from .common import PANPolicyOrderEntry, build_rule_order


def build_nat_order(
    config: PANOSConfig,
    hierarchy: PANDeviceGroupHierarchy,
) -> tuple[PANPolicyOrderEntry, ...]:
    """Order the separate NAT rulebase using explicit Panorama scope evidence.

    Panorama pre/local/post layering applies to NAT, but default rules belong
    only to the security rulebase. A configured order is not a runtime match.
    """
    rules = config.nat.rules
    if not rules:
        return ()
    identities = {
        (
            pan_scope_identity(rule.scope) if rule.scope else None,
            rule.source_path,
            rule.name,
            rule.source_order,
            rule.rulebase_position,
        )
        for rule in rules
    }
    report_identities = {
        (
            pan_scope_identity(rule.scope) if rule.scope else None,
            rule.name,
            rule.source_order,
            rule.rulebase_position,
        )
        for rule in rules
    }
    uncertain = (
        bool(hierarchy.issues or config.extraction_issues)
        or len(identities) != len(rules)
        or len(report_identities) != len(rules)
        or any(
            rule.scope is None
            or rule.source_order is None
            or rule.rulebase_position not in {"pre", "local", "post"}
            or any("target" in str(key).lower() for key in rule.raw_extra)
            for rule in rules
        )
    )
    entries = build_rule_order(config, hierarchy, [("nat", rule) for rule in rules], [])
    return tuple(
        replace(entry, complete=False, reason=entry.reason or "NAT ordering evidence is incomplete")
        if uncertain or not entry.target_scope.startswith(("device-group:", "vsys:"))
        else entry
        for entry in entries
    )


__all__ = ["build_nat_order"]
