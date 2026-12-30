"""Security assessment runner producing separate security-category findings."""

from __future__ import annotations

from ..collector import PANValidationCollector
from ..context import PANValidationContext
from ..models import PANOSValidationIssue
from .certificates import audit_certificates
from .exposure import audit_exposure
from .hygiene import audit_hygiene
from .posture import audit_posture

AUDIT_RULES = (
    ("exposure", audit_exposure),
    ("posture", audit_posture),
    ("hygiene", audit_hygiene),
    ("certificates", audit_certificates),
)


def run_security_audit(context: PANValidationContext) -> tuple[PANOSValidationIssue, ...]:
    """Execute all security assessment rules once and return deduplicated findings."""
    collector = PANValidationCollector()
    for _name, rule in AUDIT_RULES:
        rule(context, collector)
    return collector.issues


__all__ = ["AUDIT_RULES", "run_security_audit"]
