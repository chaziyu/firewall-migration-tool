"""Scope presence and hierarchy validation rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext


def validate_scopes(context: PANValidationContext, collector: PANValidationCollector) -> None:
    if not context.config.scopes:
        collector.add(
            "warning",
            "scope",
            "PAN-OS XML contains no explicit device, VSYS, or device-group scope.",
            code="PAN_MISSING_SCOPE",
            category="relationship",
        )
    for message in getattr(context.derived.scope_hierarchy, "issues", ()):
        collector.add(
            "error",
            "scope",
            message,
            code="PAN_SCOPE_CONFLICT",
            category="relationship",
            evidence=message,
        )


__all__ = ["validate_scopes"]
