"""Central deterministic registry of PAN-OS validation rules."""

from __future__ import annotations

from collections.abc import Callable

from .collector import PANValidationCollector
from .context import PANValidationContext
from .rules import (
    certificates,
    dependencies,
    extraction,
    firewall,
    identity,
    nat,
    network,
    objects,
    panorama,
    references,
    routing,
    scopes,
    security,
    system,
    vpn,
)

ValidationRule = Callable[[PANValidationContext, PANValidationCollector], None]

VALIDATION_RULES: tuple[tuple[str, ValidationRule], ...] = (
    ("extraction", extraction.validate_extraction),
    ("scopes", scopes.validate_scopes),
    ("panorama", panorama.validate_panorama),
    ("objects", objects.validate_objects),
    ("firewall", firewall.validate_firewall),
    ("network", network.validate_network),
    ("routing", routing.validate_routing),
    ("nat", nat.validate_nat),
    ("vpn", vpn.validate_vpn),
    ("security", security.validate_security),
    ("identity", identity.validate_identity),
    ("certificates", certificates.validate_certificates),
    ("system", system.validate_system),
    ("references", references.validate_references),
    ("dependencies", dependencies.validate_dependencies),
)


__all__ = ["VALIDATION_RULES", "ValidationRule"]
