"""Documented PAN-OS 11.1 standalone firewall security-rule defaults."""

from __future__ import annotations

from ..models import PANDefaultSpec, RULE_REFERENCE, USER_REFERENCE

FIREWALL_SECURITY_RULE_DEFAULTS: tuple[PANDefaultSpec, ...] = (
    PANDefaultSpec("firewall.security_rule", "rule_type", "universal", RULE_REFERENCE),
    PANDefaultSpec("firewall.security_rule", "log_start", "no", RULE_REFERENCE),
    PANDefaultSpec("firewall.security_rule", "log_end", "yes", RULE_REFERENCE),
    PANDefaultSpec("firewall.security_rule", "source_user", "any", USER_REFERENCE),
    PANDefaultSpec("firewall.security_rule", "schedule", "always", RULE_REFERENCE),
)

__all__ = ["FIREWALL_SECURITY_RULE_DEFAULTS"]
