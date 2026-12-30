"""Central registry of verified version-specific PAN-OS defaults."""

from __future__ import annotations

from .defaults import (
    FIREWALL_SECURITY_RULE_DEFAULTS,
    NETWORK_DEFAULTS,
    VPN_DEFAULTS,
)
from .models import PANDefaultSpec

DEFAULT_SPECS: tuple[PANDefaultSpec, ...] = (
    *FIREWALL_SECURITY_RULE_DEFAULTS,
    *NETWORK_DEFAULTS,
    *VPN_DEFAULTS,
)


def defaults_for_domain(domain: str, version: str | None) -> tuple[PANDefaultSpec, ...]:
    """Return verified defaults for the requested domain and PAN-OS major.minor version."""
    if not version:
        return ()
    major_minor = ".".join(version.split(".")[:2])
    return tuple(
        spec
        for spec in DEFAULT_SPECS
        if spec.domain == domain and major_minor in spec.supported_versions
    )


__all__ = ["DEFAULT_SPECS", "defaults_for_domain"]
