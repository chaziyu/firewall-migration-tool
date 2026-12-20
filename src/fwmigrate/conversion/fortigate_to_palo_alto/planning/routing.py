"""FortiGate static-route planning for Palo Alto."""

import ipaddress
import re
from collections import Counter
from dataclasses import replace
from typing import Any

from .addresses import normalize_address_subnet

from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationStatus, PlannedStaticRoute
from fwmigrate.vendors.fortigate.transform.effective_values import effective_value


def plan_routes(source: Any, options: Any, derived: Any = None):
    result = []
    routes = tuple(getattr(source, 'static_routes', ()))
    source_counts = Counter((route.vdom or 'root', route.seq_num) for route in routes)
    address_index = _route_address_index(source)
    for route in routes:
        warnings = []
        mapping = getattr(options, "vdoms", {}).get(route.vdom)
        virtual_router = mapping.virtual_router if mapping else None
        raw_dst = route.dst
        if raw_dst is None and not route.dstaddr:
            raw_dst = effective_value(derived, route.vdom, "static_route", route.seq_num, "dst")
        destination = _normalize_subnet(raw_dst) if raw_dst else None
        if raw_dst and destination is None:
            warnings.append("route destination is not a valid explicit IPv4 subnet")
        destinations = ()
        if route.dstaddr:
            if raw_dst:
                warnings.append("Route specifies both literal and named destinations; precedence requires review")
            else:
                destinations, reason = resolve_route_destination(source, route.vdom or 'root', route.dstaddr, index=address_index)
                if reason:
                    warnings.append(reason)
                elif destinations:
                    destination = destinations[0]
        interface = None
        if route.device:
            interface_mapping = getattr(options, "interfaces", {}).get(route.vdom or "root", {}).get(route.device)
            if interface_mapping and interface_mapping.target_interface:
                interface = interface_mapping.target_interface
            else:
                warnings.append(f"missing target interface mapping for {route.device!r}")
        if not virtual_router:
            warnings.append("missing target virtual-router mapping")
        if str(getattr(route, "status", "")).strip().lower() in {"disable", "disabled"}:
            warnings.append("disabled FortiGate static route cannot be safely represented as active PAN-OS routing")
        explicit_fields = getattr(route, "explicit_fields", set()) or set()
        if "priority" in explicit_fields or route.priority is not None:
            warnings.append("FortiGate route priority has no verified PAN-OS metric mapping")
        if not destination and not route.dstaddr and not raw_dst:
            warnings.append("route has no explicit destination")
        if route.dynamic_gateway not in {None, 'disable'}:
            warnings.append('Dynamic gateway requires target-specific routing design')
        if route.sdwan_zone:
            warnings.append('SD-WAN zone requires reviewed target path selection')
        if route.src:
            warnings.append('Source-specific routing requires reviewed policy-based forwarding')
        if route.vrf is not None:
            warnings.append('Explicit source VRF requires reviewed virtual-router mapping')
        if route.preferred_source is not None or route.address_family != "ipv4":
            warnings.append("route uses unsupported preferred source or address family")
        if route.distance is not None and not 10 <= route.distance <= 240:
            warnings.append("route administrative distance is outside PAN-OS range 10-240")
        for key in route.raw_extra:
            warnings.append(f"unclassified route setting {key!r} requires manual review")
        if len(destinations) > 1 and (route.seq_num is None or source_counts[(route.vdom or 'root', route.seq_num)] != 1):
            warnings.append('Route expansion requires a unique explicit source route ID')
        status = PANMigrationStatus.SUPPORTED if not warnings else PANMigrationStatus.MANUAL_REVIEW
        blackhole = getattr(route, "blackhole", None) in {"enable", "yes", "1"}
        nexthop = None if blackhole else route.gateway
        tunnel_route = (not nexthop and interface and re.fullmatch(r'tunnel\.[1-9][0-9]{0,3}', interface)
            and any((item.vdom or 'root') == (route.vdom or 'root') and item.name == route.device and item.type == 'tunnel' for item in source.interfaces))
        planned = PlannedStaticRoute(
            source_vdom=route.vdom, source_kind="static_route", source_object_type="static_route",
            source_name=str(route.seq_num) if route.seq_num is not None else destination,
            source_policy_id=route.seq_num, status=status, warnings=tuple(warnings),
            target_vsys=getattr(mapping, "vsys", None), target_name=str(route.seq_num) if route.seq_num is not None else destination,
            destination=destination, nexthop_type="discard" if blackhole else ("ip-address" if nexthop else 'none' if tunnel_route else None),
            nexthop=nexthop, admin_distance=getattr(route, "distance", None), priority=route.priority, interface=interface,
            virtual_router=virtual_router, disabled=str(getattr(route, "status", "")).strip().lower() in {"disable", "disabled"},
            description=getattr(route, "comment", None),
        )
        if len(destinations) > 1 and not warnings:
            result.extend(replace(planned, destination=prefix, target_name=f'{planned.target_name}-part-{index}')
                          for index, prefix in enumerate(destinations, 1))
        else:
            result.append(planned)
    return tuple(result)


def _route_address_index(source):
    index = {}
    for family in ('addresses', 'address_groups', 'vips', 'vip_groups'):
        for item in getattr(source, family, ()):
            index.setdefault((item.vdom or 'root', item.name), []).append((family, item))
    return index


def resolve_route_destination(source, vdom, name, *, index=None):
    """Resolve a bounded, complete union of explicit IPv4 static networks.

    Do not approximate dynamic objects, ambiguous names, exclusions or cycles.
    Individual target routes retain the original source identity for approval.
    """
    if index is None:
        index = _route_address_index(source)
    networks = set()
    visited = set()

    def visit(member, path):
        if member in path or len(path) >= 64:
            raise ValueError(f"circular or excessively nested member {member!r}")
        if member in visited:
            return
        if len(visited) >= 4096:
            raise ValueError('destination expansion exceeds 4096 resolved objects')
        candidates = index.get((vdom, member), ())
        if len(candidates) != 1:
            raise ValueError(f"missing or ambiguous member {member!r}")
        family, item = candidates[0]
        if getattr(item, 'address_family', 'ipv4') != 'ipv4':
            raise ValueError(f"non-IPv4 member {member!r}")
        if set(item.raw_extra) - {'uuid', 'color'}:
            raise ValueError(f"unclassified settings on member {member!r}")
        if family == 'address_groups':
            if (item.type not in {None, 'default', 'folder'} or item.category not in {None, 'default'}
                    or item.exclude not in {None, 'disable'} or item.exclude_members or not item.members):
                raise ValueError(f"non-static or excluded membership in group {member!r}")
            for child in item.members:
                visit(child, (*path, member))
        elif family == 'addresses':
            if (item.type not in {None, 'ipmask'} or not item.subnet
                    or getattr(item, 'sub_type', None) not in {None, 'none'}
                    or any((item.fqdn, item.start_ip, item.end_ip, item.wildcard, item.wildcard_fqdn))):
                raise ValueError(f"member {member!r} is not an explicit static subnet")
            network = normalize_address_subnet(item.subnet)
            if network is None:
                raise ValueError(f"invalid subnet on member {member!r}")
            networks.add(ipaddress.IPv4Network(network))
            if len(networks) > 256:
                raise ValueError("destination expansion exceeds 256 unique networks")
        else:
            raise ValueError(f"member {member!r} is a VIP rather than a static route destination")
        visited.add(member)

    try:
        visit(name, ())
    except ValueError as exc:
        return (), f"Route destination reference {name!r}: {exc}"
    # Do not merge adjacent prefixes: longest-prefix match is significant.
    return tuple(str(network) for network in sorted(networks)), None


def _normalize_subnet(value: str | None) -> str | None:
    if not value:
        return None
    parts = str(value).split()
    try:
        if len(parts) == 1 and "/" in parts[0]:
            return str(ipaddress.IPv4Network(parts[0], strict=True))
        if len(parts) == 2:
            return str(ipaddress.IPv4Network(f"{parts[0]}/{parts[1]}", strict=True))
    except ValueError:
        return None
    return None
