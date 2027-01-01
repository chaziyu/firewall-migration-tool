"""Shared validation context uniting config, relationships, and transformations."""

from __future__ import annotations

from dataclasses import dataclass, field
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.relationships.models import PANRelationshipResult
from fwmigrate.vendors.palo_alto.transform.models import PANTransformationResult
from ..identity import source_identity


@dataclass(frozen=True, slots=True)
class PANValidationContext:
    """Read-only context passed to every registered validation rule."""

    config: PANOSConfig
    relationships: PANRelationshipResult
    transformations: PANTransformationResult
    network_address_references: frozenset[tuple] = field(init=False, repr=False, compare=False)
    disabled_tunnels: dict[tuple, str | None] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        resolutions = self.relationships.reference_resolutions
        net_refs = frozenset(
            (item.owner_identity, item.owner_field, item.reference_name)
            for item in resolutions
            if item.resolution_reason.startswith("NETWORK_ADDRESS_OBJECT_REVIEW:")
        )
        disabled = {source_identity(tunnel): tunnel.disabled for tunnel in self.config.vpn.ipsec_tunnels}
        object.__setattr__(self, "network_address_references", net_refs)
        object.__setattr__(self, "disabled_tunnels", disabled)


__all__ = ["PANValidationContext"]
