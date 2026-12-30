"""Effective-value contracts and official PAN-OS documentation references."""

from __future__ import annotations

from dataclasses import dataclass

from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity
from ..common.evidence import ValueOrigin

RULE_REFERENCE = "https://docs.paloaltonetworks.com/ngfw/help/11-1/policies/policies-security/building-blocks-in-a-security-policy-rule"
USER_REFERENCE = "https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/security-policy/create-a-security-policy-rule"
SERVICE_REFERENCE = "https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/policy/policy-objects"


@dataclass(frozen=True, slots=True)
class PANDefaultSpec:
    """Declarative specification for a documented version-specific PAN-OS default."""

    domain: str
    field: str
    value: str
    reference: str
    supported_versions: tuple[str, ...] = ("11.1",)


@dataclass(frozen=True, slots=True)
class PANEffectiveValue:
    """Evidence-backed derived or defaulted value kept separate from source XML."""

    identity: tuple
    field: str
    value: str
    version: str
    reference: str
    origin: ValueOrigin | str = "VENDOR_DEFAULT"


def rule_identity(rule) -> tuple:
    """Return the canonical effective-value identity tuple for a PAN-OS rule."""
    return (
        pan_scope_identity(rule.scope) if rule.scope else "unscoped",
        rule.source_path,
        rule.name,
        rule.source_order,
    )


__all__ = [
    "PANDefaultSpec",
    "PANEffectiveValue",
    "RULE_REFERENCE",
    "SERVICE_REFERENCE",
    "USER_REFERENCE",
    "rule_identity",
]
