"""Authoritative PAN-OS validation entry point executing registered domain rules."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.source_model import PANOSDerivedViews
from .audit import run_security_audit
from .collector import PANValidationCollector
from .context import PANValidationContext
from .models import PANOSValidationIssue, PANOSValidationResult
from .registry import VALIDATION_RULES


def validate_panos_config(
    config: PANOSConfig,
    derived: PANOSDerivedViews,
    *,
    include_security_audit: bool = False,
) -> PANOSValidationResult:
    """Execute every registered PAN-OS validation rule once and return deduplicated findings."""
    context = PANValidationContext(config=config, derived=derived)
    collector = PANValidationCollector()
    for _name, rule in VALIDATION_RULES:
        rule(context, collector)
    issues = collector.issues
    if include_security_audit:
        issues = (*issues, *run_security_audit(context))
    return PANOSValidationResult(issues)


__all__ = ["PANOSValidationIssue", "PANOSValidationResult", "validate_panos_config"]
