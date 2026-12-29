"""Validated, immutable FortiGate extraction catalogue."""

from __future__ import annotations

from types import MappingProxyType

from ..section_registry import SECTION_REGISTRY
from .binding import validate_bindings
from .bindings import (
    automation,
    certificates,
    firewall,
    identity,
    logging,
    nat,
    network,
    objects,
    routing,
    security,
    switching,
    system,
    vpn,
    wireless,
)

# Primitive schemas without typed extraction must be explicitly listed here.
SOURCE_ONLY_PATHS: frozenset[str] = frozenset()

BINDINGS = tuple(
    sorted(
        (
            *automation.BINDINGS,
            *certificates.BINDINGS,
            *firewall.BINDINGS,
            *identity.BINDINGS,
            *logging.BINDINGS,
            *nat.BINDINGS,
            *network.BINDINGS,
            *objects.BINDINGS,
            *routing.BINDINGS,
            *security.BINDINGS,
            *switching.BINDINGS,
            *system.BINDINGS,
            *vpn.BINDINGS,
            *wireless.BINDINGS,
        ),
        key=lambda binding: binding.order,
    )
)
validate_bindings(BINDINGS, SECTION_REGISTRY, SOURCE_ONLY_PATHS)
BINDINGS_BY_ID = MappingProxyType({binding.binding_id: binding for binding in BINDINGS})
EXTENDED_BINDINGS = tuple(binding for binding in BINDINGS if binding.extended)
TYPED_SOURCE_SPECS = tuple(
    sorted((spec for binding in BINDINGS for spec in binding.projections), key=lambda spec: spec.inventory_order)
)
