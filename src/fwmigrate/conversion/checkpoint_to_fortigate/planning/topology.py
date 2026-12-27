"""Check Point Gaia interfaces, zones, and static routes to FortiOS 7.4.6."""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, ip_address, ip_network
from typing import Any

from ..models import CPFGPlanItem
from ..options import CPFGMigrationOptions
from .naming import DeterministicNamingRegistry, item_key, sanitize_fg_name
from .objects import ref_uid_name
from ...checkpoint_source_scope import ScopedCheckPointConfig


@dataclass
class TopologyPlanResult:
    items: list[CPFGPlanItem] = field(default_factory=list)
    interfaces_by_name: dict[str, CPFGPlanItem] = field(default_factory=dict)
    zones_by_name: dict[str, CPFGPlanItem] = field(default_factory=dict)


def _gaia_ip_netmask(iface: Any) -> tuple[tuple[str, str] | None, str | None]:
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
        net = ip_network(f"{ip}/{int(plen)}", strict=False)
    except ValueError:
        return None, "INTERFACE_IPV4_INVALID"
    return (str(ip), str(net.netmask)), None


def plan_topology(
    scoped: ScopedCheckPointConfig,
    naming: DeterministicNamingRegistry,
    options: CPFGMigrationOptions,
) -> TopologyPlanResult:
    result = TopologyPlanResult()
    scope_label = scoped.scope_label
    vdom = options.target_vdom
    if_map = dict(options.interface_mapping)
    zone_map = dict(options.zone_mapping)

    zone_members: dict[str, list[CPFGPlanItem]] = {}
    ordered_ifaces = sorted(
        scoped.gaia_interfaces,
        key=lambda i: (getattr(i, "vlan_id", None) is not None, getattr(i, "name", "") or ""),
    )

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
        if not mapped_if:
            blockers.append("MISSING_INTERFACE_MAPPING")
        _, source_zone = ref_uid_name(getattr(iface, "zone", None))
        if not (zone_map.get(raw_name) or zone_map.get(source_zone) or source_zone):
            blockers.append("MISSING_ZONE_MAPPING")
        deps: list[str] = []
        settings: list[tuple[str, tuple[str, ...]]] = [("vdom", (vdom,))]

        if not mapped_if:
            if vlan_id is not None and parent and parent in result.interfaces_by_name:
                mapped_if = f"{result.interfaces_by_name[parent].target_name}.{vlan_id}"
            else:
                mapped_if = f"port{idx + 1}"

        ip_pair, ip_err = _gaia_ip_netmask(iface)
        if ip_err:
            blockers.append(ip_err)
        elif ip_pair:
            settings.append(("ip", ip_pair))

        if vlan_id is not None:
            if not parent or parent not in result.interfaces_by_name:
                blockers.append("VLAN_PARENT_INTERFACE_MISSING")
            else:
                parent_item = result.interfaces_by_name[parent]
                deps.append(parent_item.key)
                settings.append(("interface", (parent_item.target_name,)))
                settings.append(("vlanid", (str(vlan_id),)))
                disposition = "CREATE"
        else:
            disposition = "CONFIGURE"

        if_item = CPFGPlanItem(
            key=item_key(scope_label, "interface", raw_name),
            family="interface",
            section="system interface",
            source_scope=scope_label,
            source_name=raw_name,
            target_name=mapped_if,
            target_vdom=vdom,
            settings=tuple(settings),
            dependencies=tuple(deps),
            blockers=tuple(dict.fromkeys(blockers)),
            source_order=idx,
            target_disposition=disposition,
            source_path=f"gaia/interface/{raw_name}",
            source_kind="CPGaiaInterface",
        )
        result.items.append(if_item)
        result.interfaces_by_name[raw_name] = if_item

        _, raw_zone_name = ref_uid_name(getattr(iface, "zone", None))
        zone_name = (
            zone_map.get(raw_name)
            or (zone_map.get(raw_zone_name) if raw_zone_name else None)
            or raw_zone_name
            or sanitize_fg_name(f"zone_{raw_name}", max_length=35, fallback="zone")
        )
        zone_members.setdefault(zone_name, []).append(if_item)

    for z_idx, (z_name, members) in enumerate(sorted(zone_members.items())):
        target_z = naming.allocate("zone", z_name, z_name, max_length=35, fallback="zone")
        z_item = CPFGPlanItem(
            key=item_key(scope_label, "zone", z_name),
            family="zone",
            section="system zone",
            source_scope=scope_label,
            source_name=z_name,
            target_name=target_z,
            target_vdom=vdom,
            settings=(("interface", tuple(m.target_name for m in members)), ("intrazone", ("deny",))),
            dependencies=tuple(m.key for m in members),
            source_order=z_idx,
            source_path=f"zone/{z_name}",
            source_kind="CPSecurityZone",
        )
        result.items.append(z_item)
        result.zones_by_name[z_name.casefold()] = z_item

    for r_idx, route in enumerate(scoped.gaia_static_routes):
        if getattr(route, "enabled", True) is False:
            continue
        fam = (getattr(route, "address_family", None) or "ipv4").lower()
        raw_dst = getattr(route, "ipv4_destination", None) or ("0.0.0.0/0" if getattr(route, "default", False) else None)
        route_name = getattr(route, "name", None) or f"route_{r_idx + 1}"
        blockers: list[str] = []
        deps: list[str] = []
        settings: list[tuple[str, tuple[str, ...]]] = []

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
                            settings.append(("dst", (str(net.network_address), str(net.netmask))))
                            settings.append(("gateway", (str(gw_ip),)))
                            if getattr(nh, "interface", None) and nh.interface in result.interfaces_by_name:
                                if_item = result.interfaces_by_name[nh.interface]
                                deps.append(if_item.key)
                                settings.append(("device", (if_item.target_name,)))
                            rank = getattr(nh, "rank", None) or getattr(route, "rank", None)
                            if rank is not None and str(rank).isdigit() and 1 <= int(rank) <= 255:
                                settings.append(("distance", (str(rank),)))
                            else:
                                settings.append(("distance", ("10",)))
                        except ValueError:
                            blockers.append("ROUTE_GATEWAY_INVALID")

        result.items.append(
            CPFGPlanItem(
                key=item_key(scope_label, "static_route", f"{r_idx}:{route_name}"),
                family="static_route",
                section="router static",
                source_scope=scope_label,
                source_name=route_name,
                target_name=str(r_idx + 1),
                target_vdom=vdom,
                settings=tuple(settings),
                dependencies=tuple(dict.fromkeys(deps)),
                blockers=tuple(dict.fromkeys(blockers)),
                source_order=r_idx,
                source_path=f"gaia/static-route/{route_name}",
                source_kind="CPGaiaStaticRoute",
            )
        )

    return result
