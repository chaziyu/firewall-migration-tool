"""Security hygiene audit rules (broad any-any allow rules)."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext


def audit_hygiene(context: PANValidationContext, collector: PANValidationCollector) -> None:
    """Flag enabled security rules permitting any source, destination, and service."""
    for rule in context.config.firewall.security_rules:
        if rule.disabled in {"yes", "true"}:
            continue
        if (
            rule.action == "allow"
            and (rule.source or []) == ["any"]
            and (rule.destination or []) == ["any"]
            and (rule.service or []) == ["any"]
        ):
            collector.add(
                "info",
                "hygiene",
                f"security rule {rule.name!r} allows any source, destination, and service",
                rule,
                "action",
                code="PAN_BROAD_ALLOW_RULE",
                category="security",
            )


__all__ = ["audit_hygiene"]
