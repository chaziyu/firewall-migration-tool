"""PAN-OS zone topology edge construction."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .models import PANTopologyRelationship, make_reference_edge


def collect_zone_edges(
    config: PANOSConfig,
    candidates,
    edges: list[PANTopologyRelationship],
) -> None:
    """Append zone-to-interface membership edges."""
    for zone in config.network.zones:
        for name in zone.members or ():
            edges.append(
                make_reference_edge(
                    zone,
                    "zone",
                    name,
                    "members",
                    "zone-interface-membership",
                    "interface",
                    candidates("interface", name, zone),
                )
            )


__all__ = ["collect_zone_edges"]
