"""Panorama scope and isolation validation rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext


def validate_panorama(context: PANValidationContext, collector: PANValidationCollector) -> None:
    # Panorama hierarchy issues and ancestor/descendant rule conflicts are validated
    # in validate_scopes and validate_firewall using the canonical scope hierarchy.
    del context, collector


__all__ = ["validate_panorama"]
