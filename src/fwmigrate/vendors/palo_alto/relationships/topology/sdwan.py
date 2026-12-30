"""PAN-OS SD-WAN interface profile topology edge construction."""

from __future__ import annotations

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .models import PANTopologyRelationship, make_reference_edge


def collect_sdwan_edges(
    config: PANOSConfig,
    candidates,
    edges: list[PANTopologyRelationship],
) -> None:
    """Append interface-to-SD-WAN-profile topology edges."""
    for interface in (*config.network.interfaces, *config.network.interface_units):
        if interface.sdwan_interface_profile:
            edges.append(
                make_reference_edge(
                    interface,
                    "interface",
                    interface.sdwan_interface_profile,
                    "sdwan_interface_profile",
                    "sdwan-interface-profile",
                    "sdwan-interface-profile",
                    candidates("sdwan-interface-profile", interface.sdwan_interface_profile, interface),
                )
            )


__all__ = ["collect_sdwan_edges"]
