"""Shared validation context uniting config, relationships, and transformations."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.source_model import PANOSDerivedViews
from ..identity import source_identity


@dataclass(frozen=True, slots=True)
class PANValidationContext:
    """Read-only context passed to every registered validation rule."""

    config: PANOSConfig
    derived: PANOSDerivedViews
    relationships: Any = None
    transformations: Any = None
    network_address_references: frozenset[tuple] = field(init=False, repr=False, compare=False)
    disabled_tunnels: dict[tuple, str | None] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        resolutions = self.derived.reference_resolutions
        net_refs = frozenset(
            (item.owner_identity, item.owner_field, item.reference_name)
            for item in resolutions
            if item.resolution_reason.startswith("NETWORK_ADDRESS_OBJECT_REVIEW:")
        )
        disabled = {source_identity(tunnel): tunnel.disabled for tunnel in self.config.vpn.ipsec_tunnels}
        object.__setattr__(self, "network_address_references", net_refs)
        object.__setattr__(self, "disabled_tunnels", disabled)
        if self.relationships is None:
            object.__setattr__(self, "relationships", getattr(self.derived, "relationships", None))
        if self.transformations is None:
            object.__setattr__(self, "transformations", getattr(self.derived, "transformations", None))


__all__ = ["PANValidationContext"]
