"""PAN-OS IPsec, IKE, GlobalProtect, and GRE tunnel topology edge construction."""

from __future__ import annotations

from collections import defaultdict

from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from ..models import scope_identity_label
from .models import PANTopologyRelationship, make_reference_edge, pan_topology_object_id


def collect_vpn_edges(
    config: PANOSConfig,
    candidates,
    edges: list[PANTopologyRelationship],
) -> None:
    """Append IPsec, IKE, GlobalProtect, and GRE topology edges."""
    for tunnel in config.vpn.ipsec_tunnels:
        for name in tunnel.ike_gateways or ():
            edges.append(
                make_reference_edge(
                    tunnel,
                    "ipsec-tunnel",
                    name,
                    "ike_gateways",
                    "ipsec-ike-gateway",
                    "ike-gateway",
                    candidates("ike-gateway", name, tunnel),
                )
            )
        if tunnel.key_type == "manual" and tunnel.manual_key_interface:
            edges.append(
                make_reference_edge(
                    tunnel,
                    "ipsec-tunnel",
                    tunnel.manual_key_interface,
                    "manual_key_interface",
                    "ipsec-manual-local-interface",
                    "interface",
                    candidates("interface", tunnel.manual_key_interface, tunnel),
                )
            )
        if tunnel.tunnel_interface:
            edges.append(
                make_reference_edge(
                    tunnel,
                    "ipsec-tunnel",
                    tunnel.tunnel_interface,
                    "tunnel_interface",
                    "ipsec-tunnel-interface",
                    "interface",
                    candidates("interface", tunnel.tunnel_interface, tunnel),
                )
            )
    for gateway in config.vpn.ike_gateways:
        if gateway.local_interface:
            edges.append(
                make_reference_edge(
                    gateway,
                    "ike-gateway",
                    gateway.local_interface,
                    "local_interface",
                    "ike-local-interface",
                    "interface",
                    candidates("interface", gateway.local_interface, gateway),
                )
            )
    for family, objects in (
        ("globalprotect-portal", config.vpn.globalprotect_portals),
        ("globalprotect-gateway", config.vpn.globalprotect_gateways),
    ):
        for owner in objects:
            if owner.local_interface:
                edges.append(
                    make_reference_edge(
                        owner,
                        family,
                        owner.local_interface,
                        "local_interface",
                        f"{family}-local-interface",
                        "interface",
                        candidates("interface", owner.local_interface, owner),
                    )
                )
    binding_counts: dict[tuple[str, str], int] = defaultdict(int)
    for binding in config.vpn.globalprotect_tunnel_bindings:
        binding_counts[(scope_identity_label(binding.scope), binding.name or "")] += 1
    for binding in config.vpn.globalprotect_tunnel_bindings:
        binding_scope = scope_identity_label(binding.scope)
        gateway_candidates = tuple(
            item
            for item in candidates("globalprotect-gateway", binding.name or "", binding)
            if item.name == binding.name
        )
        if len(gateway_candidates) == 1 and binding_counts[(binding_scope, binding.name or "")] == 1:
            owner = gateway_candidates[0]
            target_candidates = candidates("interface", binding.tunnel_interface or "", binding)
            target = target_candidates[0] if len(target_candidates) == 1 else None
            status = "RESOLVED" if target else "AMBIGUOUS" if len(target_candidates) > 1 else "UNRESOLVED"
            edges.append(
                PANTopologyRelationship(
                    pan_topology_object_id("globalprotect-gateway", owner),
                    pan_topology_object_id("interface", target) if target else None,
                    "globalprotect-gateway",
                    "interface",
                    owner.name or binding.name or "",
                    binding.tunnel_interface or "",
                    "globalprotect-tunnel-interface",
                    status,
                    scope_identity_label(owner.scope),
                    scope_identity_label(target.scope) if target else None,
                    binding.source_path,
                    target.source_path if target else None,
                    "tunnel_interface",
                    "explicit network tunnel binding resolves to one interface"
                    if target
                    else "tunnel interface reference is missing or ambiguous",
                )
            )
        else:
            status = (
                "AMBIGUOUS"
                if len(gateway_candidates) > 1 or binding_counts[(binding_scope, binding.name or "")] > 1
                else "UNRESOLVED"
            )
            edges.append(
                PANTopologyRelationship(
                    pan_topology_object_id("globalprotect-gateway-tunnel-binding", binding),
                    None,
                    "globalprotect-gateway-tunnel-binding",
                    "globalprotect-gateway",
                    binding.name or "",
                    binding.tunnel_interface or "",
                    "globalprotect-tunnel-interface",
                    status,
                    binding_scope,
                    None,
                    binding.source_path,
                    None,
                    "gateway",
                    "gateway definition is missing or ambiguous in this scope",
                )
            )
    for gre in config.network.gre_tunnels:
        if gre.tunnel_interface:
            edges.append(
                make_reference_edge(
                    gre,
                    "gre-tunnel",
                    gre.tunnel_interface,
                    "tunnel_interface",
                    "gre-tunnel-interface",
                    "interface",
                    candidates("interface", gre.tunnel_interface, gre),
                )
            )
        local_interface = (gre.local_address or {}).get("interface")
        if isinstance(local_interface, str) and local_interface:
            edges.append(
                make_reference_edge(
                    gre,
                    "gre-tunnel",
                    local_interface,
                    "local_address.interface",
                    "gre-local-interface",
                    "interface",
                    candidates("interface", local_interface, gre),
                )
            )


__all__ = ["collect_vpn_edges"]
