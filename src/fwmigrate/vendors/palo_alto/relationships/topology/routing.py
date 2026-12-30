"""PAN-OS virtual-router and logical-router topology edge construction."""

from __future__ import annotations

import json

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ...identity import source_identity
from ..models import scope_identity_label
from .models import PANTopologyRelationship, make_reference_edge, pan_topology_object_id


def collect_routing_edges(
    config: PANOSConfig,
    candidates,
    edges: list[PANTopologyRelationship],
) -> None:
    """Append virtual-router and logical-router VRF interface membership edges."""
    for router in config.routing.virtual_routers:
        for name in router.interfaces or ():
            edges.append(
                make_reference_edge(
                    router,
                    "virtual-router",
                    name,
                    "interfaces",
                    "virtual-router-interface-membership",
                    "interface",
                    candidates("interface", name, router),
                )
            )
    for router in config.routing.logical_routers:
        for vrf_index, vrf in enumerate(router.vrfs or ()):
            vrf_path = f"{router.source_path}/vrf/entry[{vrf.name or ''}][{vrf_index}]"
            vrf_id = "panos:" + json.dumps(
                ["logical-router-vrf", *source_identity(router), vrf.name, vrf_index],
                ensure_ascii=False,
                separators=(",", ":"),
            )
            for name in vrf.interfaces or ():
                interface_candidates_for_vrf = candidates("interface", name, router)
                target = interface_candidates_for_vrf[0] if len(interface_candidates_for_vrf) == 1 else None
                status = (
                    "RESOLVED"
                    if target
                    else "AMBIGUOUS"
                    if len(interface_candidates_for_vrf) > 1
                    else "UNRESOLVED"
                )
                edges.append(
                    PANTopologyRelationship(
                        vrf_id,
                        pan_topology_object_id("interface", target) if target else None,
                        "logical-router-vrf",
                        "interface",
                        f"{router.name or ''}/{vrf.name or ''}",
                        name,
                        "logical-router-interface-membership",
                        status,
                        scope_identity_label(router.scope),
                        scope_identity_label(target.scope) if target else None,
                        vrf_path,
                        target.source_path if target else None,
                        "interfaces",
                        "one interface candidate" if target else "interface reference is missing or ambiguous",
                    )
                )


__all__ = ["collect_routing_edges"]
