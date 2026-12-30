"""PAN-OS security rulebase ordering."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..scopes import PANDeviceGroupHierarchy
from .common import PANPolicyOrderEntry, build_rule_order


def build_policy_order(
    config: PANOSConfig,
    hierarchy: PANDeviceGroupHierarchy,
) -> tuple[PANPolicyOrderEntry, ...]:
    """Build read-only effective security-rule order from explicit source state.

    Panorama device-group ordering is:
        shared pre
        -> ancestor pre (highest to lowest)
        -> target device-group pre
        -> target local rules, if explicitly present
        -> target device-group post
        -> ancestor post (lowest to highest)
        -> shared post
        -> target default rules
    """
    return build_rule_order(
        config,
        hierarchy,
        [("security", rule) for rule in config.firewall.security_rules],
        [("default", rule) for rule in config.firewall.default_security_rules],
    )


__all__ = ["build_policy_order"]
