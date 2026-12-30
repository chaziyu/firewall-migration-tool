"""Certificate security audit rules."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext


def audit_certificates(context: PANValidationContext, collector: PANValidationCollector) -> None:
    """Placeholder hook for structured certificate posture checks."""
    del context, collector


__all__ = ["audit_certificates"]
