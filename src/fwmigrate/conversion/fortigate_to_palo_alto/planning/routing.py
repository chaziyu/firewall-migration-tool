"""FortiGate static-route planning for Palo Alto."""

import ipaddress
import re
from typing import Any

from fwmigrate.conversion.fortigate_to_palo_alto.models import PANMigrationStatus, PlannedStaticRoute
from fwmigrate.vendors.fortigate.relationships.references import ReferenceKind
from fwmigrate.vendors.fortigate.transform.effective_values import effective_value


def plan_routes(source: Any, options: Any, derived: Any = None):
    result = []
    for route in getattr(source, "static_routes", ()):
        warnings = []
        mapping = getattr(options, "vdoms", {}).get(route.vdom)
        virtual_router = mapping.virtual_router if mapping else None
        raw_dst = route.dst
        if raw_dst is None and not route.dstaddr:
            raw_dst = effective_value(derived, route.vdom, "static_route", route.seq_num, "dst")
        destination = _normalize_subnet(raw_dst) if raw_dst else None
        if raw_dst and destination is None:
            warnings.append("route destination is not a valid explicit IPv4 subnet")
        if not destination and route.dstaddr:
            address = None
            references = getattr(derived, "references", None)
            if references is not None:
                address = references.get(ReferenceKind.ADDRESS, vdom=route.vdom or "root", name=route.dstaddr)
            destination = _explicit_subnet(address) if address is not None else None
            if destination is None:
                warnings.append(f"route destination reference {route.dstaddr!r} is not one deterministic subnet address")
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
        if not destination and not any("destination reference" in warning for warning in warnings):
            warnings.append("route has no explicit destination")
        if route.dynamic_gateway or route.sdwan_zone or route.src or route.vrf is not None:
            warnings.append("route uses unsupported source or dynamic routing semantics")
        if route.preferred_source is not None or route.address_family != "ipv4":
            warnings.append("route uses unsupported preferred source or address family")
        if route.distance is not None and not 10 <= route.distance <= 240:
            warnings.append("route administrative distance is outside PAN-OS range 10-240")
        for key in route.raw_extra:
            warnings.append(f"unclassified route setting {key!r} requires manual review")
        status = PANMigrationStatus.SUPPORTED if not warnings else PANMigrationStatus.MANUAL_REVIEW
        blackhole = getattr(route, "blackhole", None) in {"enable", "yes", "1"}
        nexthop = None if blackhole else route.gateway
        tunnel_route = (not nexthop and interface and re.fullmatch(r'tunnel\.[1-9][0-9]{0,3}', interface)
            and any((item.vdom or 'root') == (route.vdom or 'root') and item.name == route.device and item.type == 'tunnel' for item in source.interfaces))
        result.append(PlannedStaticRoute(
            source_vdom=route.vdom, source_kind="static_route", source_object_type="static_route",
            source_name=str(route.seq_num) if route.seq_num is not None else destination,
            source_policy_id=route.seq_num, status=status, warnings=tuple(warnings),
            target_vsys=getattr(mapping, "vsys", None), target_name=str(route.seq_num) if route.seq_num is not None else destination,
            destination=destination, nexthop_type="discard" if blackhole else ("ip-address" if nexthop else 'none' if tunnel_route else None),
            nexthop=nexthop, admin_distance=getattr(route, "distance", None), priority=route.priority, interface=interface,
            virtual_router=virtual_router, disabled=str(getattr(route, "status", "")).strip().lower() in {"disable", "disabled"},
            description=getattr(route, "comment", None),
        ))
    return tuple(result)


def _explicit_subnet(address: Any) -> str | None:
    """Return only an explicitly configured, deterministic subnet value."""
    if address is None or getattr(address, "address_family", None) != "ipv4" or not getattr(address, "subnet", None):
        return None
    return _normalize_subnet(address.subnet)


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
