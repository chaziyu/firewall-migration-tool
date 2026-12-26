"""Configuration-only Check Point Gaia route candidates."""
from ipaddress import ip_address, ip_network
import json


def gateway_context(item):
    owner = item.gateway_uid or item.gateway
    if not owner and not item.cluster_member:
        return None
    return json.dumps([item.domain_uid or item.domain, owner, item.cluster_member],
                      ensure_ascii=False, separators=(",", ":"))


def configured_route_prefix(route):
    """Return an explicit destination or the prefix for an explicit family default."""
    if route.ipv4_destination or route.ipv6_destination:
        return route.ipv4_destination or route.ipv6_destination
    if route.default is True:
        return {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}.get(
            (route.address_family or "").lower()
        )
    return None


def lookup_checkpoint_configured_routes(config, dest_ip, *, gateway=None, routing_instance=None):
    try:
        target = ip_address((dest_ip or "").strip())
    except ValueError:
        return {"valid": False, "vendor": "checkpoint", "error": "Invalid destination IP address."}
    candidates = []

    def add(item, prefix, kind, state, next_hop=None, interface=None, priority=None, next_hop_state=None):
        if gateway and gateway_context(item) != gateway:
            return
        if routing_instance and item.routing_instance != routing_instance:
            return
        try:
            network = ip_network(prefix, strict=False)
        except (ValueError, TypeError):
            return
        if network.version != target.version or target not in network:
            return
        candidates.append({
            "type": kind, "destination": str(network), "prefix_len": network.prefixlen,
            "context": item.gateway or item.gateway_uid or item.cluster_member,
            "scope": item.domain_uid or item.domain, "gateway_context": gateway_context(item),
            "routing_instance": item.routing_instance,
            "interface": interface or "-", "next_hop": next_hop,
            "configured_priority": priority, "effective_state": state, "next_hop_state": next_hop_state,
        })

    for route in config.gaia_static_routes:
        prefix = configured_route_prefix(route)
        if not prefix:
            continue
        for hop in route.next_hops or (None,):
            state = ("DISABLED" if route.enabled is False or (hop and hop.enabled is False)
                     else "CONFIGURED" if route.enabled is True and hop and hop.enabled is True
                     else "STATE UNKNOWN")
            kind = ("Blackhole" if hop and hop.blackhole else "Reject" if hop and hop.reject
                    else "Configured static route")
            add(route, prefix, kind, state, hop.gateway if hop else None,
                hop.interface if hop else None, hop.priority if hop else None,
                hop.next_hop_type if hop else "Not represented")

    for interface in config.gaia_interfaces:
        # Gaia's typed mask_length is associated with its IPv4 configuration.
        # Do not reuse it as an IPv6 prefix or infer unspecified masks.
        address = interface.ipv4_address
        if address and ("/" in address or interface.mask_length is not None):
            prefix = address if "/" in address else f"{address}/{interface.mask_length}"
            state = ("DISABLED" if str(interface.state).lower() in {"off", "down", "disabled"}
                     else "CONFIGURED" if str(interface.state).lower() in {"on", "up", "enabled"}
                     else "STATE UNKNOWN")
            add(interface, prefix, "Configured connected network", state, interface=interface.name)
        address = interface.ipv6_address
        if address and ("/" in address or interface.ipv6_mask_length is not None):
            prefix = address if "/" in address else f"{address}/{interface.ipv6_mask_length}"
            state = ("DISABLED" if str(interface.state).lower() in {"off", "down", "disabled"}
                     else "CONFIGURED" if str(interface.state).lower() in {"on", "up", "enabled"}
                     else "STATE UNKNOWN")
            add(interface, prefix, "Configured connected network", state, interface=interface.name)

    candidates.sort(key=lambda row: (-row["prefix_len"], row["gateway_context"] or "",
                                     row["routing_instance"] or "",
                                     row["effective_state"] == "DISABLED", row["destination"]))
    return {"valid": True, "vendor": "checkpoint", "dest_ip": str(target), "winner": None,
            "selection_status": "CONFIGURED_CANDIDATES_ONLY", "candidates": candidates,
            "warning": "Configuration evidence only. Route installation, next-hop reachability, dynamic routing and ClusterXL forwarding are not established."}
