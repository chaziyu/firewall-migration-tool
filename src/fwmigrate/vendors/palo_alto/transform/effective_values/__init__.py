"""Version-aware PAN-OS effective-value package."""

from __future__ import annotations

from .models import (
    PANDefaultSpec,
    PANEffectiveValue,
    RULE_REFERENCE,
    SERVICE_REFERENCE,
    USER_REFERENCE,
    rule_identity,
)
from .registry import DEFAULT_SPECS, defaults_for_domain
from .resolver import (
    derive_effective_values,
    effective_value,
    predefined_service_ports,
)

__all__ = [
    "DEFAULT_SPECS",
    "PANDefaultSpec",
    "PANEffectiveValue",
    "RULE_REFERENCE",
    "SERVICE_REFERENCE",
    "USER_REFERENCE",
    "defaults_for_domain",
    "derive_effective_values",
    "effective_value",
    "predefined_service_ports",
    "rule_identity",
]
