"""Explicit Layer 3 interface, zone and static-route placement."""
from ipaddress import IPv4Address, IPv4Interface, IPv4Network

from .context import unsupported_fields
from .source_scope import identity, in_scope
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


def _topology_entry(ctx, obj):
    return [t for t in ctx.relationships.interface_topology if t.interface == obj.name and t.scope == pan_scope_identity(obj.scope)]


def _valid_vsys_ownership(ctx, obj, topology, *, has_mapped_units=False):
    if len(topology) != 1 or topology[0].issues:
        return False
    imported = topology[0].imported_vsys
    if len(imported) == 1 and ctx.scope.name in imported:
        return True
    return has_mapped_units and not imported


def plan_interfaces(ctx):
    result = []
    requirements = set(ctx.options.interfaces)
    all_interfaces = (*ctx.source.network.interfaces, *ctx.source.network.interface_units)
    for obj in all_interfaces:
        if obj.name not in requirements or not obj.scope or obj.scope.device_name != ctx.scope.device_name:
            continue
        if getattr(obj, "aggregate_group", None):
            # Aggregate member ports are emitted in the parent aggregate's `set member` list.
            continue
        target = ctx.options.interfaces[obj.name]
        reasons = unsupported_fields(obj, {"mode", "interface_family", "ipv4_addresses", "parent", "tag", "comment"})
        parent = getattr(obj, "parent", None)
        mapped_units = [u for u in ctx.source.network.interface_units if u.parent == obj.name and u.name in requirements and u.scope == obj.scope]
        topology = _topology_entry(ctx, obj)
        if not _valid_vsys_ownership(ctx, obj, topology, has_mapped_units=bool(mapped_units)):
            reasons.append("Interface ownership/topology is incomplete or ambiguous.")
        settings, dependencies = {"vdom": ctx.options.vdom}, []
        family = obj.interface_family
        disposition = "CREATE"
        if family not in {"ethernet", "aggregate-ethernet", "loopback"} or (not parent and family != "loopback" and obj.mode != "layer3" and not mapped_units):
            reasons.append("Only Layer 3 ethernet, aggregate-ethernet, VLAN units and loopback interfaces are supported.")
        if parent:
            parents = [p for p in ctx.source.network.interfaces if p.name == parent and p.scope == obj.scope]
            if len(parents) != 1 or parent not in ctx.options.interfaces or not str(obj.tag or "").isdigit() or not 1 <= int(obj.tag) <= 4094:
                reasons.append("Explicit VLAN parent mapping and tag are required.")
            else:
                dependencies.append(identity(parents[0], "interface"))
                settings.update({"interface": ctx.options.interfaces[parent], "vlanid": obj.tag})
        elif family == "aggregate-ethernet":
            members = sorted(
                (m for m in ctx.source.network.interfaces if m.scope == obj.scope and getattr(m, "aggregate_group", None) == obj.name),
                key=lambda m: m.name or "",
            )
            allowed_ports = set(ctx.options.profile.get("ports", []))
            if not members:
                reasons.append("Aggregate interface requires at least one physical member interface.")
            elif any(m.name not in ctx.options.interfaces or ctx.options.interfaces[m.name] not in allowed_ports for m in members):
                reasons.append("Every aggregate member interface must map to a reviewed target port.")
            else:
                settings.update({"type": "aggregate", "member": tuple(ctx.options.interfaces[m.name] for m in members)})
        elif family == "loopback":
            settings["type"] = "loopback"
        else:
            disposition = "CONFIGURE"
            if target not in ctx.options.profile.get("ports", []):
                reasons.append("Physical interface must be in the reviewed target port list.")
        require_ip = family != "aggregate-ethernet" or not mapped_units or bool(obj.ipv4_addresses)
        if require_ip:
            if obj.ipv4_addresses is None or len(obj.ipv4_addresses) != 1:
                reasons.append("Exactly one explicit primary IPv4 address is required.")
            else:
                try:
                    ip = IPv4Interface(obj.ipv4_addresses[0])
                    settings["ip"] = (str(ip.ip), str(ip.netmask))
                except ValueError:
                    reasons.append("Invalid primary IPv4 interface address.")
        if ctx.options.profile.get("vdom_mode") == "single":
            settings.pop("vdom")
        result.append(ctx.item(obj, "interface", "system interface", settings, dependencies, reasons,
                               target_name=target, disposition=disposition, global_scope=True))
    return result


def plan_zones(ctx, interfaces, *, tunnel_to_phase1=None):
    result = []
    tunnel_map = tunnel_to_phase1 or {}
    for obj in ctx.source.network.zones:
        if not in_scope(obj, ctx.scope):
            continue
        reasons = unsupported_fields(obj, {"network_type", "members"})
        deps, members = [], []
        if obj.network_type != "layer3" or not obj.members:
            reasons.append("Only nonempty Layer 3 zones are supported.")
        for member in obj.members or ():
            if member in tunnel_map:
                p1_key, p1_name = tunnel_map[member]
                deps.append(p1_key)
                members.append(p1_name)
                continue
            matches = [i for i in interfaces if i.source_name == member]
            if len(matches) != 1:
                reasons.append("Every zone member requires an explicit unique interface mapping.")
            else:
                deps.append(matches[0].key)
                members.append(matches[0].target_name)
        target = ctx.options.zones.get(obj.name)
        if not target:
            reasons.append("Choose a target zone.")
        # Explicit deny prevents accidental FortiGate intra-zone access; defaults are reviewed separately.
        result.append(ctx.item(obj, "zone", "system zone", {"interface": members, "intrazone": "deny"}, deps, reasons,
                               target_name=target or ctx.name(obj)))
    return result


def plan_routes(ctx, interfaces, *, tunnel_to_phase1=None):
    result = []
    tunnel_map = tunnel_to_phase1 or {}
    routers = [r for r in ctx.source.routing.virtual_routers if r.scope and r.scope.device_name == ctx.scope.device_name]
    for router in routers:
        if not any(i.source_name in (router.interfaces or ()) for i in interfaces) and not any(
            t in (router.interfaces or ()) for t in tunnel_map
        ):
            continue
        for number, obj in enumerate(router.static_routes or (), 1):
            reasons = unsupported_fields(obj, {"destination", "nexthop", "nexthop_type", "nexthop_ip_address", "interface", "admin_distance", "router_name", "router_type", "address_family"})
            settings, deps = {}, []
            vrf = ctx.options.routers.get(router.name)
            matches = [i for i in interfaces if i.source_name == obj.interface]
            tunnel_target = tunnel_map.get(obj.interface)
            if vrf != 0:
                reasons.append("Initial static-route support requires an explicit VRF 0 mapping; routing-domain merging is prohibited.")
            if len(routers) != 1:
                reasons.append("Multiple source routing domains require manual isolation design.")
            if tunnel_target is not None:
                settings["device"] = tunnel_target[1]
                deps.append(tunnel_target[0])
            elif len(matches) != 1:
                reasons.append("Route requires a mapped outgoing interface.")
            else:
                settings["device"] = matches[0].target_name
                deps.append(matches[0].key)
            try:
                net = IPv4Network(obj.destination, strict=False)
                if tunnel_target is not None and obj.nexthop_type in {None, "none"} and not obj.nexthop_ip_address:
                    if obj.admin_distance is None or not 1 <= int(obj.admin_distance) <= 255:
                        raise ValueError
                    settings.update({"dst": (str(net.network_address), str(net.netmask)), "distance": obj.admin_distance})
                else:
                    if obj.nexthop_type != "ip-address":
                        raise ValueError
                    gateway = IPv4Address(obj.nexthop_ip_address)
                    outgoing = [i for i in (*ctx.source.network.interfaces, *ctx.source.network.interface_units)
                                if i.name == obj.interface and i.scope == router.scope]
                    if any(gateway == IPv4Interface(address).ip
                           for interface in outgoing for address in interface.ipv4_addresses or ()):
                        reasons.append("Route next hop is the outgoing interface's own address; correct the source route.")
                    connected = [IPv4Interface(address).network for interface in outgoing for address in interface.ipv4_addresses or ()]
                    if connected and not any(gateway in subnet for subnet in connected):
                        reasons.append("Route next hop is not within a directly connected subnet of the outgoing interface.")
                    if obj.admin_distance is None or not 1 <= int(obj.admin_distance) <= 255:
                        raise ValueError
                    settings.update({"dst": (str(net.network_address), str(net.netmask)), "gateway": str(gateway),
                                     "distance": obj.admin_distance})
            except (ValueError, TypeError):
                reasons.append("Route needs explicit supported IPv4 next hop, prefix and administrative distance.")
            result.append(ctx.item(obj, "static_route", "router static", settings, deps, reasons, target_name=str(number)))
    return result
