"""Check Point Gaia interfaces, zones, and static routes to PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from typing import Any

from ..models import CPPANPlanItem
from ..options import CPPANMigrationOptions
from .naming import DeterministicNamingRegistry, item_key, sanitize_pan_name
from .objects import ref_uid_name
from ...checkpoint_source_scope import ScopedCheckPointConfig


@dataclass
class TopologyPlanResult:
    items: list[CPPANPlanItem] = field(default_factory=list)
    interfaces_by_name: dict[str, CPPANPlanItem] = field(default_factory=dict)
    zones_by_name: dict[str, CPPANPlanItem] = field(default_factory=dict)


def _gaia_ip_cidr(iface: Any) -> tuple[str | None, str | None]:
    if getattr(iface, "ipv6_address", None):
        return None, "IPV6_INTERFACE_UNSUPPORTED"
    addr = getattr(iface, "ipv4_address", None)
    plen = getattr(iface, "mask_length", None)
    if not addr or plen is None:
        return None, "INTERFACE_IPV4_REQUIRED"
    try:
        ip = ip_address(str(addr).strip())
        if not isinstance(ip, IPv4Address) or not 0 <= int(plen) <= 32:
            raise ValueError
    except ValueError:
        return None, "INTERFACE_IPV4_INVALID"
    return f"{ip}/{int(plen)}", None


def plan_topology(
    scoped: ScopedCheckPointConfig,
    naming: DeterministicNamingRegistry,
    options: CPPANMigrationOptions,
) -> TopologyPlanResult:
    result = TopologyPlanResult()
    scope_label = scoped.scope_label
    vsys = options.target_vsys
    vr_name = options.virtual_router
    if_map = dict(options.interface_mapping)
    zone_map = dict(options.zone_mapping)

    zone_members: dict[str, list[CPPANPlanItem]] = {}
    ordered_ifaces = sorted(scoped.gaia_interfaces, key=lambda i: getattr(i, "name", "") or "")

    # Ensure physical parents are processed before VLAN subinterfaces
    ordered_ifaces.sort(key=lambda i: (getattr(i, "vlan_id", None) is not None, getattr(i, "name", "") or ""))

    for idx, iface in enumerate(ordered_ifaces):
        raw_name = (getattr(iface, "name", None) or "").strip()
        if not raw_name:
            continue
        state = (getattr(iface, "state", None) or "on").strip().lower()
        if state in {"off", "down", "disabled"}:
            continue

        parent = getattr(iface, "parent_interface", None)
        vlan_id = getattr(iface, "vlan_id", None)
        mapped_if = if_map.get(raw_name)
        blockers: list[str] = []
        _, source_zone = ref_uid_name(getattr(iface, "zone", None))
        if not (zone_map.get(raw_name) or zone_map.get(source_zone) or source_zone):
            blockers.append("MISSING_ZONE_MAPPING")
        deps: list[str] = []
        paths: list[tuple[str, ...]] = []

        if not mapped_if:
            if vlan_id is not None and parent and parent in result.interfaces_by_name:
                parent_target = result.interfaces_by_name[parent].target_name
                mapped_if = f"{parent_target}.{vlan_id}"
            else:
                blockers.append("MISSING_INTERFACE_MAPPING")
                mapped_if = f"ethernet1/{idx + 1}"

        cidr, ip_err = _gaia_ip_cidr(iface)
        if ip_err:
            blockers.append(ip_err)

        if vlan_id is not None:
            if not parent or parent not in result.interfaces_by_name:
                blockers.append("VLAN_PARENT_INTERFACE_MISSING")
            else:
                deps.append(result.interfaces_by_name[parent].key)
                parent_target = result.interfaces_by_name[parent].target_name
                if "." not in mapped_if:
                    mapped_if = f"{parent_target}.{vlan_id}"
                paths.append(("network", "interface", "ethernet", parent_target, "layer3", "units", mapped_if, "tag", str(vlan_id)))
                if cidr:
                    paths.append(("network", "interface", "ethernet", parent_target, "layer3", "units", mapped_if, "ip", cidr))
        else:
            paths.append(("network", "interface", "ethernet", mapped_if, "layer3"))
            if cidr:
                paths.append(("network", "interface", "ethernet", mapped_if, "layer3", "ip", cidr))

        paths.append(("import", "network", "interface", mapped_if))
        if_key = item_key(scope_label, "interface", raw_name)
        if_item = CPPANPlanItem(
            key=if_key,
            family="interface",
            section="interface",
            source_scope=scope_label,
            source_name=raw_name,
            target_name=mapped_if,
            target_vsys=vsys,
            set_paths=tuple(paths),
            settings=(("ip", cidr),) if cidr else (),
            dependencies=tuple(deps),
            blockers=tuple(dict.fromkeys(blockers)),
            source_order=idx,
            source_path=f"gaia/interface/{raw_name}",
            source_kind="CPGaiaInterface",
        )
        result.items.append(if_item)
        result.interfaces_by_name[raw_name] = if_item

        _, raw_zone_name = ref_uid_name(getattr(iface, "zone", None))
        zone_name = zone_map.get(raw_name) or (zone_map.get(raw_zone_name) if raw_zone_name else None) or raw_zone_name or sanitize_pan_name(f"zone_{raw_name}", fallback="zone")
        zone_members.setdefault(zone_name, []).append(if_item)

    # Zones
    for z_idx, (z_name, members) in enumerate(sorted(zone_members.items())):
        target_z = naming.allocate("zone", z_name, z_name, fallback="zone")
        z_key = item_key(scope_label, "zone", z_name)
        z_paths = tuple(("zone", target_z, "network", "layer3", m.target_name) for m in members)
        z_item = CPPANPlanItem(
            key=z_key,
            family="zone",
            section="zone",
            source_scope=scope_label,
            source_name=z_name,
            target_name=target_z,
            target_vsys=vsys,
            set_paths=z_paths,
            settings=(("layer3", tuple(m.target_name for m in members)),),
            dependencies=tuple(m.key for m in members),
            blockers=(),
            source_order=z_idx,
            source_path=f"zone/{z_name}",
            source_kind="CPSecurityZone",
        )
        result.items.append(z_item)
        result.zones_by_name[z_name.casefold()] = z_item
        for m in members:
            result.zones_by_name[m.source_name.casefold()] = z_item

    # Virtual Router container + Static routes
    vr_key = item_key(scope_label, "virtual_router", vr_name)
    vr_if_deps = [i.key for i in result.interfaces_by_name.values() if not i.blockers]
    vr_paths = [("network", "virtual-router", vr_name, "interface", result.interfaces_by_name[n].target_name)
                for n in sorted(result.interfaces_by_name) if not result.interfaces_by_name[n].blockers]
    if not vr_paths:
        vr_paths = [("network", "virtual-router", vr_name)]
    vr_item = CPPANPlanItem(
        key=vr_key,
        family="virtual_router",
        section="virtual-router",
        source_scope=scope_label,
        source_name=vr_name,
        target_name=vr_name,
        target_vsys=vsys,
        set_paths=tuple(vr_paths),
        dependencies=tuple(vr_if_deps),
        source_order=0,
        source_path=f"virtual-router/{vr_name}",
        source_kind="VirtualRouter",
    )
    result.items.append(vr_item)

    for r_idx, route in enumerate(scoped.gaia_static_routes):
        if getattr(route, "enabled", True) is False:
            continue
        fam = (getattr(route, "address_family", None) or "ipv4").lower()
        raw_dst = getattr(route, "ipv4_destination", None) or ("0.0.0.0/0" if getattr(route, "default", False) else None)
        route_name = getattr(route, "name", None) or f"route_{r_idx + 1}"
        r_key = item_key(scope_label, "static_route", f"{r_idx}:{route_name}")
        target_r = naming.allocate("static_route", f"{r_idx}:{route_name}", route_name, fallback="route")
        blockers: list[str] = []
        deps = [vr_key]
        paths: list[tuple[str, ...]] = []

        if fam == "ipv6" or getattr(route, "ipv6_destination", None):
            blockers.append("IPV6_ROUTE_UNSUPPORTED")
        else:
            try:
                net = ip_network(str(raw_dst), strict=False)
                if not isinstance(net, IPv4Network):
                    raise ValueError
            except (ValueError, TypeError):
                blockers.append("ROUTE_DESTINATION_INVALID")
                net = None

            nh_list = list(getattr(route, "next_hops", ()) or ())
            valid_nhs = [nh for nh in nh_list if getattr(nh, "enabled", True) is not False]
            if len(valid_nhs) != 1:
                blockers.append("ROUTE_NEXT_HOP_AMBIGUOUS_OR_MISSING")
            elif net is not None:
                nh = valid_nhs[0]
                if getattr(nh, "blackhole", False) or getattr(nh, "reject", False):
                    blockers.append("ROUTE_BLACKHOLE_UNSUPPORTED")
                else:
                    gw = getattr(nh, "gateway", None)
                    if not gw:
                        blockers.append("ROUTE_GATEWAY_MISSING")
                    else:
                        try:
                            gw_ip = ip_address(str(gw).strip())
                            if not isinstance(gw_ip, IPv4Address):
                                raise ValueError
                            base = ("network", "virtual-router", vr_name, "routing-table", "ip", "static-route", target_r)
                            paths.append((*base, "destination", str(net)))
                            paths.append((*base, "nexthop", "ip-address", str(gw_ip)))
                            if getattr(nh, "interface", None) and nh.interface in result.interfaces_by_name:
                                if_item = result.interfaces_by_name[nh.interface]
                                deps.append(if_item.key)
                                paths.append((*base, "interface", if_item.target_name))
                            rank = getattr(nh, "rank", None) or getattr(route, "rank", None)
                            if rank is not None and str(rank).isdigit() and 1 <= int(rank) <= 255:
                                paths.append((*base, "metric", str(rank)))
                        except ValueError:
                            blockers.append("ROUTE_GATEWAY_INVALID")

        result.items.append(
            CPPANPlanItem(
                key=r_key,
                family="static_route",
                section="static-route",
                source_scope=scope_label,
                source_name=route_name,
                target_name=target_r,
                target_vsys=vsys,
                set_paths=tuple(paths),
                dependencies=tuple(dict.fromkeys(deps)),
                blockers=tuple(dict.fromkeys(blockers)),
                source_order=r_idx,
                source_path=f"gaia/static-route/{route_name}",
                source_kind="CPGaiaStaticRoute",
            )
        )

    return result
