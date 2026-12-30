"""Selected static-route configuration evidence, not route installation or simulation."""

from collections import defaultdict
from ipaddress import ip_address, ip_network

from .address_presentation import address_object_id
from .object_relationships import fortigate_identity, fortigate_owner_id, pan_scope_key, source_identity_key
from .policy_relationships import _edge, _fg_resolve, _names


def pan_route_id(router, route, router_index, route_index, vrf_index=None):
    return address_object_id(("palo_alto", "static-route", *source_identity_key(router),
                              router_index, vrf_index, route_index, *source_identity_key(route)))


def pan_router_id(router, section, index):
    return address_object_id(("palo_alto", section, index, *source_identity_key(router)))


def pan_interface_id(item):
    return address_object_id(("palo_alto", "route-interface", *source_identity_key(item)))


def _gateway_evidence(owner_id, gateway, addresses, scope):
    """A positive subnet containment result is not evidence of ARP/ND or forwarding."""
    try:
        target = ip_address(gateway or "")
    except ValueError:
        return []
    if target.is_unspecified:
        return []
    matches = []
    networks = []
    for address in addresses:
        try:
            raw = str(address or "").strip()
            # A bare host address has no reported subnet length.
            if "/" not in raw and " " not in raw:
                continue
            network = ip_network(raw.replace(" ", "/", 1) if "/" not in raw else raw, strict=False)
        except ValueError:
            continue
        if network.version == target.version and network.prefixlen > 0:
            networks.append(str(network))
            if target in network:
                matches.append(str(network))
    if matches:
        reason = "Next hop is inside reported interface subnet(s): " + ", ".join(dict.fromkeys(matches))
        status = "derived"
    elif networks:
        reason = "No matching reported interface subnet; recursive resolution, dynamic addressing and reachability are not evaluated"
        status = "review"
    else:
        reason = "No comparable configured interface subnet reported"
        status = "unverified"
    return [_edge(owner_id, "Gateway subnet evidence", "gateway", str(target), status, reason=reason, scope=scope)]


def fortigate_route_relationships(config, index, object_id):
    from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind as K

    matches = [route for i, route in enumerate(config.routing.static_routes)
               if fortigate_owner_id("routes", route, i) == object_id]
    if len(matches) != 1:
        raise ValueError("Static route owner is unavailable or ambiguous")
    route = matches[0]
    edges = []
    targets = {}
    for section, items in (("interfaces", config.network.interfaces), ("zones", config.network.zones)):
        for i, item in enumerate(items):
            targets[id(item)] = dict(id=fortigate_owner_id(section, item, i), section=section)
    for i, sdwan in enumerate(config.network.sdwan_settings):
        for zone in sdwan.zones:
            targets[id(zone)] = dict(id=fortigate_owner_id("sdwan", sdwan, i), section="sdwan")
    if route.dstaddr:
        kinds = (K.ADDRESS6, K.ADDRESS_GROUP6) if route.address_family == "ipv6" else (K.ADDRESS, K.ADDRESS_GROUP)
        status, target, reason = _fg_resolve(index, route, route.dstaddr, kinds)
        navigation = None
        if status == "resolved":
            for section, items, path in (("addresses", config.objects.addresses, "firewall address"),
                                          ("address_groups", config.objects.address_groups, "firewall addrgrp")):
                if any(target is item for item in items):
                    identity_path = path + ("6" if target.address_family == "ipv6" else "")
                    navigation = dict(id=fortigate_identity(target, identity_path), section=section)
                    break
        edges.append(_edge(object_id, "Destination objects", "dstaddr", route.dstaddr, status, navigation, reason, route.vdom))
    if route.blackhole == "enable":
        return edges
    for field, kinds in (("device", (K.INTERFACE, K.ZONE, K.SDWAN_ZONE, K.IPSEC_PHASE1)),
                         ("sdwan_zone", (K.SDWAN_ZONE,))):
        for name in _names(getattr(route, field, None)):
            status, target, reason = _fg_resolve(index, route, name, kinds)
            category = "SD-WAN zones" if field == "sdwan_zone" else "Egress references"
            # The SD-WAN subsection has no row inspector: report its association
            # without advertising a record-navigation action that cannot open it.
            navigation = targets.get(id(target))
            if navigation and navigation["section"] == "sdwan":
                category = "SD-WAN zones"
                navigation = None
            edges.append(_edge(object_id, category, field, name, status, navigation, reason, route.vdom))
            if status == "resolved" and field == "device" and any(target is iface for iface in config.network.interfaces):
                ips = [target.ip, *(item.ip for item in target.secondary_ips)]
                if target.ipv6:
                    ips.append(target.ipv6.ip6_address)
                if route.vrf is not None and target.vrf is not None and route.vrf != target.vrf:
                    edges.append(_edge(object_id, "Routing context evidence", "vrf", str(route.vrf), "review",
                                       reason=f"Configured route VRF {route.vrf} differs from interface VRF {target.vrf}; gateway comparison omitted",
                                       scope=route.vdom))
                elif route.dynamic_gateway != "enable":
                    edges.extend(_gateway_evidence(object_id, route.gateway, ips, route.vdom))
                # A same-name IPsec definition is reported separately, not treated
                # as proof that the tunnel is established.
                tunnels = [t for t in config.vpn.ipsec_phase1 if t.vdom == route.vdom and t.name == name]
                if len(tunnels) == 1:
                    edges.append(_edge(object_id, "VPN associations", "device", name, "reported",
                                       reason="Same scoped interface and Phase 1 name; operational binding not verified", scope=route.vdom))
    return edges


def palo_alto_route_relationships(config, resolutions, topology_edges, object_id):
    from fwmigrate.vendors.palo_alto.relationships.topology import pan_topology_object_id

    owners = []
    identity_counts = {}
    for section, routers in (("virtual_routers", config.routing.virtual_routers), ("logical_routers", config.routing.logical_routers)):
        for ri, router in enumerate(routers):
            contexts = [(None, router)] if section == "virtual_routers" else list(enumerate(router.vrfs or ()))
            for vi, context in contexts:
                for si, route in enumerate(context.static_routes or ()):
                    identity = source_identity_key(route)
                    identity_counts[identity] = identity_counts.get(identity, 0) + 1
                    if pan_route_id(router, route, ri, si, vi) == object_id:
                        owners.append((section, ri, router, route, vi, context))
    if len(owners) != 1:
        raise ValueError("Static route owner is unavailable or ambiguous")
    section, ri, router, route, vi, context = owners[0]
    scope = pan_scope_key(router.scope)
    edges = [_edge(object_id, "Routing context", "router", router.name or "Unnamed router", "resolved",
                   dict(id=pan_router_id(router, section, ri), section=section), scope=scope)]
    if vi is not None:
        edges.append(_edge(object_id, "Routing context", "vrf", context.name or "Unnamed VRF", "configured", scope=scope))
    identity = source_identity_key(route)
    if identity_counts[identity] != 1:
        edges.append(_edge(object_id, "Reference coverage", "source_identity", route.name or "Static route", "ambiguous",
                           reason="Duplicate source identity prevents safe association with reference resolutions", scope=scope))
        return edges
    interfaces = (*config.network.interfaces, *config.network.interface_units)
    address_targets = defaultdict(list)
    for name, items in (("addresses", config.objects.addresses), ("address_groups", config.objects.address_groups)):
        for item in items:
            address_targets[item.source_path, pan_scope_key(item.scope), item.name].append(
                dict(id=address_object_id(("palo_alto", *source_identity_key(item))), section=name)
            )
    for ref in resolutions:
        if ref.owner_family not in ("route", "static-route") or tuple(ref.owner_identity) != identity:
            continue
        status = ref.status.lower()
        target_scope = pan_scope_key(ref.resolved_target_scope)
        navigation = None
        if status == "resolved" and ref.owner_field == "interface":
            matches = [item for item in interfaces if item.name == ref.reference_name
                       and item.source_path == ref.target_source_path and pan_scope_key(item.scope) == target_scope]
            if len(matches) == 1:
                iface = matches[0]
                navigation = dict(id=pan_interface_id(iface), section="interface_topology")
                ips = [*(iface.ipv4_addresses or ()), *(ip.address for ip in iface.ipv6_addresses or () if ip.enable != "no")]
                if iface.name in (context.interfaces or ()):
                    edges.append(_edge(object_id, "Routing context evidence", "interfaces", iface.name, "reported",
                                       reason="Interface is listed in the selected routing context", scope=scope))
                    if route.nexthop_type in (None, "ip-address"):
                        edges.extend(_gateway_evidence(object_id, route.nexthop_ip_address, ips, scope))
                else:
                    edges.append(_edge(object_id, "Routing context evidence", "interfaces", iface.name, "unverified",
                                       reason="Interface membership in this router/VRF is not reported; gateway comparison omitted", scope=scope))
                iface_id = pan_topology_object_id("interface", iface)
                for edge in topology_edges:
                    if edge.target_id == iface_id and edge.status == "RESOLVED" and edge.relation_type == "ipsec-tunnel-interface":
                        edges.append(_edge(object_id, "VPN associations", "interface", edge.source_name, "resolved",
                                           reason="Reported IPsec tunnel binding", scope=edge.source_scope))
            elif len(matches) > 1:
                status = "ambiguous"
        elif status == "resolved" and ref.owner_field in ("destination", "nexthop_ip_address"):
            matches = address_targets.get((ref.target_source_path, target_scope, ref.reference_name), ())
            if len(matches) == 1:
                navigation = matches[0]
            elif len(matches) > 1:
                status = "ambiguous"
        elif status == "resolved" and ref.owner_field == "nexthop":
            next_section = "virtual_routers" if route.nexthop_type == "next-vr" else "logical_routers"
            candidates = config.routing.virtual_routers if next_section == "virtual_routers" else config.routing.logical_routers
            matches = [(i, item) for i, item in enumerate(candidates) if item.name == ref.reference_name
                       and item.source_path == ref.target_source_path and pan_scope_key(item.scope) == target_scope]
            if len(matches) == 1:
                i, item = matches[0]
                navigation = dict(id=pan_router_id(item, next_section, i), section=next_section)
            elif len(matches) > 1:
                status = "ambiguous"
        if status == "source_only" and ref.resolution_reason == "PAN-OS address literal":
            status = "literal"
        category = {"interface": "Egress references", "nexthop": "Next router", "destination": "Destination objects",
                    "nexthop_ip_address": "Gateway objects", "bfd_profile": "Monitoring references"}.get(ref.owner_field, "Other references")
        edges.append(_edge(object_id, category, ref.owner_field, ref.reference_name, status, navigation,
                           ref.resolution_reason, target_scope if ref.resolved_target_scope else scope))
    return edges
