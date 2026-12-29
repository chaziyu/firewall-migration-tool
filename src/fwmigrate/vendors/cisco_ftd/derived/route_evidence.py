"""Compare archived route destinations while preserving source and scope uncertainty."""
from collections import defaultdict
from ipaddress import ip_address, ip_network


def _network(value):
    try:
        return str(ip_network(value, strict=False)) if isinstance(value, str) else None
    except ValueError:
        return None


def _address(value):
    try:
        return str(ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def build_route_evidence(config):
    if config.source_plane != "fmc-backup":
        return {}
    native, cli = defaultdict(list), defaultdict(list)
    result = {"vms": {}, "lina": {}}
    for route in config.routes:
        if route.source_plane == "fmc-backup-vms":
            key = _network(route.destination.value if route.destination else None)
            if key:
                native[key].append(route)
            elif route.source_id:
                result["vms"][route.source_id] = {"status": "DESTINATION_UNVERIFIED"}
    for route in config.static_routes:
        attrs = route.source_attributes
        if attrs.get("source_plane") != "fmc-backup-lina":
            continue
        value = route.destination
        if value and route.mask and "/" not in value:
            value += "/" + route.mask
        key = _network(value)
        if key:
            cli[key].append(route)
        elif (line := attrs.get("source_line_number")) is not None:
            result["lina"][line] = {"status": "DESTINATION_UNVERIFIED"}
    for key in native.keys() | cli.keys():
        left, right = native.get(key, ()), cli.get(key, ())
        status = ("AMBIGUOUS_DESTINATION" if len(left) > 1 or len(right) > 1 else
                  "UNIQUE_DESTINATION_CANDIDATE" if left and right else "NO_DESTINATION_MATCH")
        detail = {"status": status, "scope_verified": False}
        if len(left) == len(right) == 1:
            vms, lina = left[0], right[0]
            vg = _address(vms.gateway.value if vms.gateway else None)
            lg = _address(lina.gateway)
            vi = vms.interface.name if vms.interface else None
            li = lina.interface
            detail.update(
                vms_id=vms.source_id, lina_line=lina.source_attributes.get("source_line_number"),
                gateway_comparison="UNVERIFIED" if not vg or not lg else "EQUAL" if vg == lg else "DIFFERENT",
                interface_comparison="UNVERIFIED" if not vi or not li else
                "EQUAL" if vi.casefold() == li.casefold() else "DIFFERENT",
            )
        for route in left:
            if route.source_id:
                result["vms"][route.source_id] = dict(detail)
        for route in right:
            line = route.source_attributes.get("source_line_number")
            if line is not None:
                result["lina"][line] = dict(detail)
    return result
