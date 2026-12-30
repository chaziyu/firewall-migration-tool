"""System, administrator, and logging profile validation rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..common.identity import check_duplicate_names
from ..context import PANValidationContext


def validate_system(context: PANValidationContext, collector: PANValidationCollector) -> None:
    for family, items in (
        ("administrator", context.config.system.administrators),
        ("admin-role", context.config.system.admin_roles),
        ("log-setting", context.config.logging.log_forwarding_profiles),
    ):
        check_duplicate_names(collector, family, items)


__all__ = ["validate_system"]
