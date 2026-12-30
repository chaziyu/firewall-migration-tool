"""Unified Palo Alto PAN-OS validation and security audit package."""

from __future__ import annotations

from .audit import AUDIT_RULES, run_security_audit
from .collector import PANValidationCollector
from .context import PANValidationContext
from .models import (
    PANOSValidationIssue,
    PANOSValidationResult,
    ValidationCategory,
    ValidationSeverity,
)
from .registry import VALIDATION_RULES, ValidationRule
from .validator import validate_panos_config

__all__ = [
    "AUDIT_RULES",
    "PANOSValidationIssue",
    "PANOSValidationResult",
    "PANValidationCollector",
    "PANValidationContext",
    "VALIDATION_RULES",
    "ValidationCategory",
    "ValidationRule",
    "ValidationSeverity",
    "run_security_audit",
    "validate_panos_config",
]
