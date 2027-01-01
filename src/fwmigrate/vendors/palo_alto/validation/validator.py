"""Authoritative PAN-OS validation entry point executing registered domain rules."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.relationships.models import PANRelationshipResult
from fwmigrate.vendors.palo_alto.source_model import PANOSDerivedViews
from fwmigrate.vendors.palo_alto.transform.models import PANTransformationResult
from .audit import run_security_audit
from .collector import PANValidationCollector
from .context import PANValidationContext
from .models import PANOSValidationIssue, PANOSValidationResult
from .registry import VALIDATION_RULES


def validate_panos_config(
    config: PANOSConfig,
    relationships: PANRelationshipResult | PANOSDerivedViews,
    transformations: PANTransformationResult | None = None,
    *,
    include_security_audit: bool = False,
) -> PANOSValidationResult:
    """Execute every registered PAN-OS validation rule once and return deduplicated findings."""
    # Keep the old derived-view call shape as a migration bridge for Stage C
    # consumers; the authoritative pipeline passes both semantic results.
    if isinstance(relationships, PANOSDerivedViews):
        derived = relationships
        relationships = derived.relationships
        transformations = derived.transformations
    if relationships is None or transformations is None:
        raise TypeError("relationships and transformations are required")
    context = PANValidationContext(config=config, relationships=relationships, transformations=transformations)
    collector = PANValidationCollector()
    for _name, rule in VALIDATION_RULES:
        rule(context, collector)
    issues = collector.issues
    if include_security_audit:
        issues = (*issues, *run_security_audit(context))
    return PANOSValidationResult(issues)


__all__ = ["PANOSValidationIssue", "PANOSValidationResult", "validate_panos_config"]
