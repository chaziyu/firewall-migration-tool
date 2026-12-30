"""PAN-OS unified reference index and resolver package."""

from __future__ import annotations

from .index import ReferenceIndex, build_reference_index
from .models import (
    PANIndexedObject,
    PANReferenceFieldSpec,
    PANReferenceResolution,
    PANShadowedObject,
    PREDEFINED_IP_EDLS,
    PREDEFINED_PROFILES,
    PREDEFINED_REGIONS,
    PREDEFINED_SERVICES,
    PROFILE_FAMILIES,
    SPECIAL_VALUES,
    is_address_literal,
)
from .registry import DOMAIN_COLLECTORS, REFERENCE_FIELD_SPECS, resolve_references
from .resolver import (
    detect_shadowing,
    resolve_interface_reference,
    resolve_reference,
    resolve_zone_protection_reference,
)

__all__ = [
    "DOMAIN_COLLECTORS",
    "PANIndexedObject",
    "PANReferenceFieldSpec",
    "PANReferenceResolution",
    "PANShadowedObject",
    "PREDEFINED_IP_EDLS",
    "PREDEFINED_PROFILES",
    "PREDEFINED_REGIONS",
    "PREDEFINED_SERVICES",
    "PROFILE_FAMILIES",
    "REFERENCE_FIELD_SPECS",
    "ReferenceIndex",
    "SPECIAL_VALUES",
    "build_reference_index",
    "detect_shadowing",
    "is_address_literal",
    "resolve_interface_reference",
    "resolve_reference",
    "resolve_references",
    "resolve_zone_protection_reference",
]
