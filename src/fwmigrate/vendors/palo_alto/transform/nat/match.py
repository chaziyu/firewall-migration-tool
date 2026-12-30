"""PAN-OS NAT match-condition semantic derivation."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.nat.rule import PANNATRule
from .models import PANNATMatchSemantics


def derive_nat_match(rule: PANNATRule) -> PANNATMatchSemantics:
    """Derive immutable NAT match conditions preserving explicit source order."""
    return PANNATMatchSemantics(
        from_zones=tuple(rule.from_zones or ()),
        to_zones=tuple(rule.to_zones or ()),
        to_interface=rule.to_interface,
        source=tuple(rule.source or ()),
        destination=tuple(rule.destination or ()),
        service=rule.service,
        nat_type=rule.nat_type,
    )


__all__ = ["derive_nat_match"]
