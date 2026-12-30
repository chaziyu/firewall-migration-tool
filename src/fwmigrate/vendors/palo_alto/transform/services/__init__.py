"""PAN-OS service transformation package."""

from __future__ import annotations

from .models import (
    PANDerivedService,
    PANDerivedServiceGroup,
    PANProtocolPortSemantics,
    PANServiceTransformResult,
)
from .predefined import resolve_predefined_services
from .protocols import derive_service_protocols
from .transformer import transform_services

__all__ = [
    "PANDerivedService",
    "PANDerivedServiceGroup",
    "PANProtocolPortSemantics",
    "PANServiceTransformResult",
    "derive_service_protocols",
    "resolve_predefined_services",
    "transform_services",
]
