"""Palo Alto PAN-OS Site-to-Site IPSec VPN 'All-in-One' 4-layer inspector."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from fwmigrate.analysis.objects.ip_match import weak_crypto_findings
from .identity import source_identity
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from fwmigrate.vendors.palo_alto.source_model import PANOSDerivedViews
from .relationships.topology import pan_topology_object_id


def _scope_str(scope: PANSourceScope | None) -> str:
    return pan_scope_identity(scope) if scope else "<unscoped>"


def _is_yes(value: Any) -> bool:
    return str(value or "").strip().lower() in {"yes", "true", "1", "disabled", "disable"}


def _resolution_owner_key(owner) -> tuple[Any, ...]:
    source_record_id = getattr(owner, "source_record_id", None)
    return ("record", source_record_id) if source_record_id is not None else ("identity", source_identity(owner))


def _resolved_semantic(
    resolution_index: dict[tuple[Any, ...], tuple[Any, ...]],
    semantic_index: dict[tuple[str, str, str | None, str | None], tuple[Any, ...]],
    owner,
    field: str,
    family: str,
    name: str | None,
):
    if not name:
        return None
    resolutions = resolution_index.get((*_resolution_owner_key(owner), field, name), ())
    if len(resolutions) != 1:
        return None
    resolution = resolutions[0]
    if resolution.status != "RESOLVED" or resolution.target_source_path is None or resolution.resolved_target_scope is None:
        return None
    semantic_key = (family, pan_scope_identity(resolution.resolved_target_scope), resolution.target_source_path, name)
    matches = semantic_index.get(semantic_key, ())
    return matches[0] if len(matches) == 1 else None


def build_paloalto_vpn_inspector(config: PANOSConfig, relationships, transformations=None) -> list[dict[str, Any]]:
    """Build stitched 4-layer IPSec inspector rows for all PAN-OS IPSec tunnels."""
    # The derived snapshot remains accepted for security-audit callers during
    # Stage C migration; the web/reporting path supplies canonical results.
    if isinstance(relationships, PANOSDerivedViews):
        derived = relationships
        relationships = derived.relationships
        transformations = derived.transformations
    if relationships is None:
        raise TypeError("relationships are required")
    if transformations is None:
        raise TypeError("transformations are required")
    reference_index = relationships.reference_index
    resolution_lists: dict[tuple[Any, ...], list[Any]] = defaultdict(list)
    for item in relationships.reference_resolutions:
        resolution_lists[(*(
            ("record", item.owner_source_record_id)
            if item.owner_source_record_id is not None
            else ("identity", item.owner_identity)
        ), item.owner_field, item.reference_name)].append(item)
    resolution_index = {key: tuple(items) for key, items in resolution_lists.items()}
    semantic_lists: dict[tuple[str, str, str | None, str | None], list[Any]] = defaultdict(list)
    for item in (*transformations.vpn.ike_crypto_profiles, *transformations.vpn.ipsec_crypto_profiles):
        semantic_lists[(item.kind, _scope_str(item.source_scope), item.source_path, item.name)].append(item)
    semantic_index = {key: tuple(items) for key, items in semantic_lists.items()}
    topology_by_id = {item.topology_id: item for item in relationships.interface_topology}
    interfaces_by_id = {
        pan_topology_object_id("interface", item): item
        for item in (*config.network.interfaces, *config.network.interface_units)
    }
    gateways_by_id = {pan_topology_object_id("ike-gateway", item): item for item in config.vpn.ike_gateways}
    relationships_by_source: dict[str, list[Any]] = defaultdict(list)
    for edge in relationships.topology_relationships:
        relationships_by_source[edge.source_id].append(edge)

    routes_by_interface_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for vr in config.routing.virtual_routers:
        for route in vr.static_routes or ():
            candidates = reference_index.interface_candidates(route.interface, route.scope) if route.interface and reference_index else ()
            if len(candidates) != 1 or candidates[0].model is None:
                continue
            interface = candidates[0].model
            if interface is not None:
                routes_by_interface_id[pan_topology_object_id("interface", interface)].append({
                    "route_id": route.name, "router": vr.name, "destination": route.destination,
                    "gateway": route.nexthop_ip_address or route.nexthop, "device": route.interface,
                    "distance": route.admin_distance, "scope": _scope_str(route.scope),
                })
    for lr in config.routing.logical_routers:
        for vrf in lr.vrfs or ():
            router_label = f"{lr.name}/{vrf.name}" if vrf.name else lr.name
            for route in vrf.static_routes or ():
                candidates = reference_index.interface_candidates(route.interface, route.scope) if route.interface and reference_index else ()
                if len(candidates) != 1 or candidates[0].model is None:
                    continue
                interface = candidates[0].model
                if interface is not None:
                    routes_by_interface_id[pan_topology_object_id("interface", interface)].append({
                        "route_id": route.name, "router": router_label, "destination": route.destination,
                        "gateway": route.nexthop_ip_address or route.nexthop, "device": route.interface,
                        "distance": route.admin_distance, "scope": _scope_str(route.scope),
                    })

    resolved_zone_refs_by_owner: dict[Any, set[tuple[str, str]]] = {}
    for item in relationships.reference_resolutions:
        if (
            item.owner_field in {"from_zones", "to_zones"}
            and item.status == "RESOLVED"
            and item.resolved_target_scope is not None
            and item.reference_name is not None
        ):
            resolved_zone_refs_by_owner.setdefault(item.owner_identity, set()).add(
                (_scope_str(item.resolved_target_scope), item.reference_name)
            )
    rule_identities = [(rule, source_identity(rule)) for rule in config.firewall.security_rules]

    rows: list[dict[str, Any]] = []
    for tunnel in config.vpn.ipsec_tunnels:
        sc = _scope_str(tunnel.scope)
        t_intf = tunnel.tunnel_interface
        tunnel_id = pan_topology_object_id("ipsec-tunnel", tunnel)
        tunnel_relationships = relationships_by_source.get(tunnel_id, ())

        # Layer 1: IKE Gateways, Crypto Profiles, Proxy IDs
        gw_details: list[dict[str, Any]] = []
        ike_versions: list[str] = []
        peer_addrs: list[str] = []
        weak_algos: list[str] = []
        any_gw_disabled = False

        gateway_edges = [edge for edge in tunnel_relationships if edge.relation_type == "ipsec-ike-gateway"]
        for gw_name, gateway_edge in zip(tunnel.ike_gateways or (), gateway_edges):
            gw = gateways_by_id.get(gateway_edge.target_id) if gateway_edge.status == "RESOLVED" else None
            if gw is None:
                gw_details.append({"name": gw_name, "resolved": False, "resolution_status": gateway_edge.status,
                                   "resolution_reason": gateway_edge.reason})
                continue
            gateway_id = gateway_edge.target_id
            gw_disabled = _is_yes(gw.disabled if gw.disabled is not None else ((gw.raw_extra or {}).get("disabled") if isinstance(gw.raw_extra, dict) else None))
            if gw_disabled:
                any_gw_disabled = True
            if gw.ike_version:
                ike_versions.append(gw.ike_version)
            if gw.peer_address:
                peer_addrs.append(gw.peer_address)
            crypto_field = "ikev2_crypto_profile" if str(gw.ike_version or "").startswith("ikev2") else "ikev1_crypto_profile"
            crypto_name = getattr(gw, crypto_field)
            if not crypto_name:
                crypto_field = "ikev2_crypto_profile" if gw.ikev2_crypto_profile else "ikev1_crypto_profile"
                crypto_name = getattr(gw, crypto_field)
            ike_prof = _resolved_semantic(
                resolution_index, semantic_index, gw, crypto_field, "ike-crypto-profile", crypto_name
            )
            if ike_prof is not None:
                weak_algos.extend(weak_crypto_findings(
                    [*ike_prof.encryption, *ike_prof.authentication],
                    ike_prof.dh_groups,
                ))
            local_edge = next((edge for edge in relationships_by_source.get(gateway_id, ())
                               if edge.relation_type == "ike-local-interface"), None)
            local_topology = topology_by_id.get(local_edge.target_id) if local_edge and local_edge.status == "RESOLVED" else None
            gw_details.append({
                "name": gw.name,
                "resolved": True,
                "resolution_status": gateway_edge.status,
                "disabled": gw_disabled,
                "ike_version": gw.ike_version,
                "local_interface": gw.local_interface,
                "local_ip": gw.local_ip,
                "local_endpoint_status": local_edge.status if local_edge else "SOURCE_ONLY",
                "local_endpoint": {
                    "interface": local_topology.interface if local_topology else gw.local_interface,
                    "physical_interfaces": list(local_topology.physical_interfaces) if local_topology else [],
                    "topology_path": list(local_topology.path) if local_topology else [],
                    "aggregate": local_topology.aggregate if local_topology else None,
                    "relationship_type": local_edge.relation_type if local_edge and local_topology else None,
                },
                "peer_address": gw.peer_address,
                "authentication_method": gw.authentication_method,
                "ike_crypto_profile": crypto_name,
                "ike_crypto_encryption": list(ike_prof.encryption) if ike_prof else [],
                "ike_crypto_auth": list(ike_prof.authentication) if ike_prof else [],
                "ike_crypto_dh": list(ike_prof.dh_groups) if ike_prof else [],
                "nat_traversal": gw.nat_traversal,
            })

        ipsec_prof = _resolved_semantic(
            resolution_index, semantic_index, tunnel, "ipsec_crypto_profile", "ipsec-crypto-profile",
            tunnel.ipsec_crypto_profile,
        )
        if ipsec_prof is not None:
            weak_algos.extend(weak_crypto_findings(
                [*ipsec_prof.encryption, *ipsec_prof.authentication],
                ipsec_prof.dh_groups,
            ))

        p2_rows = [
            {
                "name": proxy.name,
                "local_selector": proxy.local,
                "remote_selector": proxy.remote,
                "protocol": proxy.protocol or proxy.protocol_number,
                "local_port": proxy.local_port,
                "remote_port": proxy.remote_port,
                "address_family": proxy.address_family,
            }
            for proxy in (tunnel.proxy_ids or ())
        ]

        # Layer 2: Tunnel Interface, Zone & VR Binding
        tunnel_interface_edge = next((edge for edge in tunnel_relationships
                                      if edge.relation_type == "ipsec-tunnel-interface"), None)
        manual_endpoint_edge = next((edge for edge in tunnel_relationships
                                     if edge.relation_type == "ipsec-manual-local-interface"), None)
        topo = topology_by_id.get(tunnel_interface_edge.target_id) if tunnel_interface_edge and tunnel_interface_edge.status == "RESOLVED" else None
        iface_obj = interfaces_by_id.get(tunnel_interface_edge.target_id) if tunnel_interface_edge and tunnel_interface_edge.status == "RESOLVED" else None
        manual_endpoint = topology_by_id.get(manual_endpoint_edge.target_id) if manual_endpoint_edge and manual_endpoint_edge.status == "RESOLVED" else None
        bound_zone_keys = {
            (edge.source_scope, edge.source_name)
            for edge in relationships.topology_relationships
            if edge.relation_type == "zone-interface-membership"
            and edge.status == "RESOLVED"
            and edge.target_id == (tunnel_interface_edge.target_id if tunnel_interface_edge else None)
        }
        bound_zones = sorted({name for _scope, name in bound_zone_keys})
        bound_vrs = sorted(
            {
                edge.source_name
                for edge in relationships.topology_relationships
                if edge.relation_type in {"virtual-router-interface-membership", "logical-router-interface-membership"}
                and edge.status == "RESOLVED"
                and edge.target_id == (tunnel_interface_edge.target_id if tunnel_interface_edge else None)
                and edge.source_name
            }
        )
        binding = {
            "tunnel_interface": t_intf,
            "tunnel_interface_found": iface_obj is not None and topo is not None,
            "tunnel_interface_status": tunnel_interface_edge.status if tunnel_interface_edge else "SOURCE_ONLY",
            "tunnel_interface_topology_id": topo.topology_id if topo else None,
            "tunnel_ip": ", ".join(getattr(iface_obj, "ipv4_addresses", None) or ()) or None,
            "zones": bound_zones,
            "virtual_routers": bound_vrs,
            "virtual_router": ", ".join(bound_vrs) or None,
        }

        # Layer 3: Static Routes pointing to tunnel interface
        route_rows = list(routes_by_interface_id.get(tunnel_interface_edge.target_id, ())) if tunnel_interface_edge and tunnel_interface_edge.status == "RESOLVED" else []

        # Layer 4: Security Rules matching bound zone(s)
        policy_rows: list[dict[str, Any]] = []
        if bound_zone_keys:
            for rule, rule_id in rule_identities:
                if resolved_zone_refs_by_owner.get(rule_id, set()) & bound_zone_keys:
                    policy_rows.append({
                        "name": rule.name,
                        "scope": _scope_str(rule.scope),
                        "from_zones": list(rule.from_zones or ()),
                        "to_zones": list(rule.to_zones or ()),
                        "source": list(rule.source or ()),
                        "destination": list(rule.destination or ()),
                        "application": list(rule.application or ()),
                        "services": list(rule.service or ()),
                        "action": rule.action,
                        "disabled": rule.disabled,
                    })

        # Accidental NAT check across PAN-OS NAT rules
        nat_exposures: list[dict[str, Any]] = []
        for nat in config.nat.rules:
            if _is_yes(nat.disabled) or nat.source_translation is None:
                continue
            nat_interface_candidates = reference_index.interface_candidates(nat.to_interface, nat.scope) if nat.to_interface and reference_index else ()
            nat_interface_match = False
            if len(nat_interface_candidates) == 1 and nat_interface_candidates[0].model is not None:
                nat_interface_match = pan_topology_object_id(
                    "interface", nat_interface_candidates[0].model
                ) == (tunnel_interface_edge.target_id if tunnel_interface_edge else None)
            nat_zone_match = any(
                item.owner_identity == source_identity(nat)
                and item.owner_field == "to_zones" and item.status == "RESOLVED"
                and item.resolved_target_scope is not None
                and (_scope_str(item.resolved_target_scope), item.reference_name) in bound_zone_keys
                for item in relationships.reference_resolutions
            )
            egress_match = nat_interface_match or nat_zone_match
            if egress_match:
                nat_exposures.append({
                    "kind": "Source NAT",
                    "name": nat.name or "NAT rule",
                    "detail": f"to-zones={nat.to_zones or []}, to-interface={nat.to_interface or ''}",
                })

        # Automated Misconfiguration Checks
        findings: list[dict[str, str]] = []
        tunnel_disabled = _is_yes(tunnel.disabled) or any_gw_disabled
        if tunnel_disabled:
            findings.append({
                "severity": "critical",
                "code": "TUNNEL_DISABLED",
                "message": "IPsec tunnel or its IKE gateway is administratively disabled.",
            })

        if not p2_rows:
            findings.append({
                "severity": "info",
                "code": "MISSING_PHASE2",
                "message": "No explicit Proxy IDs configured (route-based 0.0.0.0/0 selector).",
            })

        if not t_intf or not bound_zones or not bound_vrs:
            missing_parts = []
            if not t_intf:
                missing_parts.append("tunnel interface")
            if not bound_zones:
                missing_parts.append("security zone")
            if not bound_vrs:
                missing_parts.append("virtual/logical router")
            findings.append({
                "severity": "warning",
                "code": "MISSING_TUNNEL_BINDING",
                "message": f"Incomplete tunnel interface binding: missing {', '.join(missing_parts)}.",
            })

        if not route_rows:
            findings.append({
                "severity": "warning",
                "code": "MISSING_STATIC_ROUTE",
                "message": f"No static route points to tunnel interface '{t_intf or 'unset'}'.",
            })

        has_allow_policy = any(
            not _is_yes(p.get("disabled")) and str(p.get("action") or "").strip().lower() == "allow"
            for p in policy_rows
        )
        if not has_allow_policy:
            findings.append({
                "severity": "warning",
                "code": "MISSING_ALLOW_POLICY",
                "message": "No enabled security rule with action=allow references the tunnel's zone(s).",
            })

        for exposure in nat_exposures:
            findings.append({
                "severity": "warning",
                "code": "ACCIDENTAL_NAT",
                "message": f"Possible accidental SNAT on site-to-site traffic: {exposure['name']} ({exposure['detail']}).",
            })

        if any(ver.strip().lower() in {"ikev1", "ikev2-preferred"} for ver in ike_versions):
            findings.append({
                "severity": "warning",
                "code": "LEGACY_IKEV1",
                "message": f"IKE gateway allows legacy IKEv1 ({', '.join(dict.fromkeys(ike_versions))}).",
            })

        weak_unique = list(dict.fromkeys(weak_algos))
        if weak_unique:
            findings.append({
                "severity": "warning",
                "code": "WEAK_CRYPTO",
                "message": f"Weak IKE/IPsec cipher or DH group detected: {', '.join(weak_unique)}.",
            })

        if tunnel_disabled:
            health = "disabled"
        elif any(f["severity"] == "critical" for f in findings):
            health = "critical"
        elif any(f["severity"] == "warning" for f in findings):
            health = "warning"
        else:
            health = "healthy"

        rows.append({
            "health": health,
            "name": tunnel.name,
            "scope": sc,
            "vpn_mode": "route-based",
            "remote_gateway": ", ".join(dict.fromkeys(peer_addrs)) or None,
            "ike_version": ", ".join(dict.fromkeys(ike_versions)) or None,
            "tunnel_interface": t_intf,
            "zones": bound_zones,
            "virtual_router": binding["virtual_router"],
            "phase2_count": len(p2_rows),
            "route_count": len(route_rows),
            "policy_count": len(policy_rows),
            "finding_count": len(findings),
            "phase1": {
                "key_type": tunnel.key_type,
                "manual_key_endpoint": {
                    "interface": manual_endpoint.interface if manual_endpoint else tunnel.manual_key_interface,
                    "local_ip": tunnel.manual_key_local_ip,
                    "floating_ip": tunnel.manual_key_local_floating_ip,
                    "physical_interfaces": list(manual_endpoint.physical_interfaces) if manual_endpoint else [],
                    "topology_path": list(manual_endpoint.path) if manual_endpoint else [],
                    "resolution_status": manual_endpoint_edge.status if manual_endpoint_edge else ("SOURCE_ONLY" if tunnel.key_type == "manual" else None),
                } if tunnel.key_type == "manual" else None,
                "ike_gateways": gw_details,
                "ipsec_crypto_profile": tunnel.ipsec_crypto_profile,
                "ipsec_esp_encryption": list(ipsec_prof.encryption) if ipsec_prof else [],
                "ipsec_esp_authentication": list(ipsec_prof.authentication) if ipsec_prof else [],
                "ipsec_dh_group": ipsec_prof.dh_groups[0] if ipsec_prof and ipsec_prof.dh_groups else None,
                "tunnel_monitor": tunnel.tunnel_monitor,
                "tunnel_monitor_destination_ip": tunnel.tunnel_monitor_destination_ip,
            },
            "phase2": p2_rows,
            "binding": binding,
            "routes": route_rows,
            "policies": policy_rows,
            "nat_exposures": nat_exposures,
            "findings": findings,
        })
    return rows
