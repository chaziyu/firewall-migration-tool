"""Longest-Prefix-Match (LPM) Route Lookup for FortiGate and Palo Alto configs."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from typing import Any

from fwmigrate.vendors.cisco_asa.derived import ASADerivedViews
from fwmigrate.vendors.cisco_asa.model.source import CiscoASAConfig
from fwmigrate.vendors.fortigate.model.source import FGConfig
from fwmigrate.vendors.fortigate.exposure_context import ExposureContext
from fwmigrate.vendors.palo_alto.model.source import PANOSConfig


def _parse_int(val: Any, default: int) -> int:
    try:
        return int(str(val).strip())
    except (TypeError, ValueError):
        return default


def _parse_network(cidr_or_mask: str | None) -> IPv4Network | IPv6Network | None:
    raw = str(cidr_or_mask or "").strip()
    if not raw or raw in ("-", "none"):
        return None
    normalized = raw.replace(" ", "/", 1) if " " in raw and "/" not in raw else raw
    try:
        return ip_network(normalized, strict=False)
    except ValueError:
        return None


def lookup_fortigate_route(
    config: FGConfig,
    dest_ip: str,
    *,
    vdom: str | None = None,
) -> dict[str, Any]:
    """Perform LPM route lookup across FortiGate connected interfaces and static routes."""
    raw_ip = (dest_ip or "").strip()
    try:
        target = ip_address(raw_ip)
    except ValueError:
        return {"valid": False, "vendor": "fortigate", "error": f"Invalid IP address: '{raw_ip}'."}

    vdom_filter = (vdom or "").strip()
    vdom_set: set[str] = set()
    context = ExposureContext(config)
    unresolved = []
    addresses = {}
    groups = {}
    for addr in config.addresses:
        addresses.setdefault((addr.vdom or "root", addr.name), []).append(addr)
    for group in config.address_groups:
        groups.setdefault((group.vdom or "root", group.name), []).append(group)

    def networks(vdom_name, name, family, visited=frozenset()):
        key = (vdom_name, name)
        if key in visited or len(visited) >= 32:
            return None
        rows, grps = addresses.get(key, []), groups.get(key, [])
        if len(rows) + len(grps) != 1:
            return None
        if rows:
            row = rows[0]
            if row.address_family != family or row.type not in (None, "ipmask", "ipprefix"):
                return None
            net = _parse_network(row.subnet if family == "ipv4" else row.ip6)
            return [net] if net is not None else None
        group = grps[0]
        if group.address_family != family or group.exclude == "enable" or group.exclude_members or not group.members:
            return None
        result = []
        for member in group.members:
            resolved = networks(vdom_name, member, family, visited | {key})
            if resolved is None:
                return None
            result.extend(resolved)
            if len(result) > 4096:
                return None
        return result

    candidates: list[dict[str, Any]] = []

    for iface in config.interfaces:
        iface_vdom = iface.vdom or "root"
        vdom_set.add(iface_vdom)
        if vdom_filter and vdom_filter.lower() != "all" and iface_vdom.lower() != vdom_filter.lower():
            continue
        if (iface.type or "").strip().lower() == "zone":
            continue
        if not context.active(iface):
            continue

        ip_candidates: list[str] = []
        if iface.ip:
            ip_candidates.append(iface.ip)
        for sec in iface.secondary_ips:
            if sec.ip and iface.secondary_ip != "disable":
                ip_candidates.append(sec.ip)
        if iface.ipv6 and iface.ipv6.ip6_address:
            ip_candidates.append(iface.ipv6.ip6_address)

        for ip_str in ip_candidates:
            net = _parse_network(ip_str)
            if net is None or net.version != target.version or net.prefixlen == 0:
                continue
            if target in net:
                candidates.append(
                    {
                        "vdom": iface_vdom,
                        "type": "Connected",
                        "destination": str(net),
                        "prefix_len": net.prefixlen,
                        "gateway": "Directly Connected",
                        "interface": iface.name,
                        "distance": 0,
                        "priority": 0,
                        "comment": iface.alias or iface.description or "-",
                        "_sort": (-net.prefixlen, 0, 0),
                    }
                )

    for sr in config.static_routes:
        sr_vdom = sr.vdom or "root"
        vdom_set.add(sr_vdom)
        if vdom_filter and vdom_filter.lower() != "all" and sr_vdom.lower() != vdom_filter.lower():
            continue
        if (sr.status or "enable").strip().lower() in ("disable", "disabled"):
            continue

        if (sr.address_family == "ipv4") != (target.version == 4):
            continue
        if sr.dstaddr:
            nets = networks(sr_vdom, sr.dstaddr, sr.address_family)
        elif sr.dst:
            net = _parse_network(sr.dst)
            nets = [net] if net is not None else None
        elif any("internet-service" in str(key).replace("_", "-") for key in sr.raw_extra):
            nets = None
        else:
            nets = [_parse_network("0.0.0.0/0" if target.version == 4 else "::/0")]
        if nets is None:
            unresolved.append(f"Route #{sr.seq_num}: unresolved destination")
            continue
        if sr.src and sr.src not in {"0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0"}:
            unresolved.append(f"Route #{sr.seq_num}: source-specific route")
            continue
        is_blackhole = (sr.blackhole or "").lower() == "enable"
        zones = list(sr.sdwan_zone)
        if sr.device and not zones:
            if any(sr.device in zone_names for (owner, _), zone_names in context.sdwan.items() if owner == sr_vdom):
                zones = [sr.device]
            elif sr.device in {"virtual-wan-link", "sdwan"}:
                zones = ["virtual-wan-link"]
        paths = []
        if is_blackhole:
            paths = [("blackhole", "Blackhole")]
        elif zones:
            for sdwan in config.sdwans:
                if (sdwan.vdom or "root") != sr_vdom or sdwan.status == "disable":
                    continue
                for member in sdwan.members:
                    iface = context.interfaces.get((sr_vdom, member.interface))
                    if (member.zone or "virtual-wan-link") in zones and member.status != "disable" and iface and context.active(iface):
                        paths.append((iface.name, member.gateway or "Dynamic / unverified"))
            if not paths:
                unresolved.append(f"Route #{sr.seq_num}: SD-WAN members unresolved")
                paths = [("-", "Unresolved SD-WAN")]
        elif sr.device:
            iface = context.interfaces.get((sr_vdom, sr.device))
            if iface is not None and not context.active(iface):
                continue
            paths = [(sr.device, sr.gateway or "-")]
        else:
            paths = [("-", sr.gateway or "-")]
            unresolved.append(f"Route #{sr.seq_num}: egress unresolved")
        for net in nets:
            if net is None or net.version != target.version or target not in net:
                continue
            dist = sr.distance if sr.distance is not None else (1 if zones else 10)
            prio = sr.priority if sr.priority is not None else 0
            for iface_name, gateway in dict.fromkeys(paths):
                candidates.append({
                    "vdom": sr_vdom, "type": "Blackhole" if is_blackhole else "SD-WAN" if zones else "Static",
                    "destination": str(net), "prefix_len": net.prefixlen,
                    "gateway": gateway, "interface": iface_name,
                    "distance": dist, "priority": prio, "comment": sr.comment or "-",
                    "route_id": sr.seq_num, "sdwan_zones": zones,
                    "_sort": (-net.prefixlen, dist, prio),
                })

    candidates.sort(key=lambda c: c["_sort"])
    best = [c for c in candidates if c["_sort"] == candidates[0]["_sort"]] if candidates else []
    paths = sorted({c["interface"] for c in best if c["interface"] not in {"-", "blackhole"}})
    dynamic = any(
        (not vdom_filter or vdom_filter.lower() == "all" or (row.vdom or "root").lower() == vdom_filter.lower())
        for row in (*config.router_bgp, *config.router_ospf, *config.router_ospf6, *config.router_rip)
    )
    ambiguous = bool(best and (len({(c["vdom"], c["interface"], c["gateway"]) for c in best}) > 1
                               or best[0]["type"] == "SD-WAN" or best[0]["interface"] == "-"))
    for cand in candidates:
        cand.pop("_sort", None)

    active_pr = sum(
        1
        for pr in config.policy_routes
        if (not vdom_filter or vdom_filter.lower() == "all" or (pr.vdom or "root").lower() == vdom_filter.lower())
        and (pr.status or "enable").strip().lower() not in ("disable", "disabled")
    )

    return {
        "valid": True,
        "vendor": "fortigate",
        "dest_ip": str(target),
        "winner": candidates[0] if candidates else None,
        "candidates": candidates,
        "best_candidates": best,
        "candidate_interfaces": paths,
        "selection_status": "unverified" if ambiguous or dynamic or unresolved else "configured",
        "ambiguous": ambiguous,
        "dynamic_routing": dynamic,
        "unresolved_routes": list(dict.fromkeys(unresolved)),
        "active_policy_routes": active_pr,
        "vdoms": sorted(vdom_set or {"root"}),
    }


def _pa_interface_networks(config: PANOSConfig) -> dict[str, list[IPv4Network | IPv6Network]]:
    iface_nets: dict[str, list[IPv4Network | IPv6Network]] = {}

    def _add(name: str | None, ip_str: str | None) -> None:
        if not name:
            return
        net = _parse_network(ip_str)
        if net is not None:
            iface_nets.setdefault(name.strip(), []).append(net)

    for iface in config.interfaces:
        if (iface.link_state or "").strip().lower() == "down":
            continue
        for ip_str in iface.ipv4_addresses or []:
            _add(iface.name, ip_str)
        for ip6 in iface.ipv6_addresses or []:
            if (ip6.enable or "yes").lower() != "no":
                _add(iface.name, ip6.address)

    for unit in config.interface_units:
        for ip_str in unit.ipv4_addresses or []:
            _add(unit.name, ip_str)
        for ip6 in unit.ipv6_addresses or []:
            if (ip6.enable or "yes").lower() != "no":
                _add(unit.name, ip6.address)

    return iface_nets


def _extract_raw_interfaces(raw_extra: dict[str, Any]) -> list[str]:
    raw_intf = raw_extra.get("interface")
    if isinstance(raw_intf, list):
        return [str(x).strip() for x in raw_intf if str(x).strip()]
    if isinstance(raw_intf, dict):
        members = raw_intf.get("member")
        if isinstance(members, list):
            return [str(x).strip() for x in members if str(x).strip()]
        if isinstance(members, str) and members.strip():
            return [members.strip()]
    return []


def lookup_paloalto_route(
    config: PANOSConfig,
    dest_ip: str,
    *,
    virtual_router: str = "all",
) -> dict[str, Any]:
    """Perform LPM route lookup across Palo Alto Virtual Routers and Logical Routers."""
    raw_ip = (dest_ip or "").strip()
    try:
        target = ip_address(raw_ip)
    except ValueError:
        return {"valid": False, "vendor": "palo_alto", "error": f"Invalid IP address: '{raw_ip}'."}

    iface_nets = _pa_interface_networks(config)
    vr_filter = (virtual_router or "all").strip()
    vr_names: list[str] = []
    candidates: list[dict[str, Any]] = []

    def _eval_router(router_name: str, interfaces: list[str], static_routes: list[Any], static_ad: int) -> None:
        if router_name not in vr_names:
            vr_names.append(router_name)
        if vr_filter.lower() != "all" and router_name.lower() != vr_filter.lower():
            return

        for iname in interfaces:
            for net in iface_nets.get(iname.strip(), []):
                if net.version == target.version and target in net:
                    candidates.append(
                        {
                            "virtual_router": router_name,
                            "type": "Connected",
                            "route_name": f"connected ({iname.strip()})",
                            "destination": str(net),
                            "prefix_len": net.prefixlen,
                            "next_hop": "Directly Connected",
                            "interface": iname.strip(),
                            "ad": 0,
                            "metric": 0,
                            "_sort": (-net.prefixlen, 0, 0),
                        }
                    )

        for sr in static_routes:
            net = _parse_network(sr.destination)
            if net is None or net.version != target.version:
                continue
            if target in net:
                ad = _parse_int(sr.admin_distance, static_ad)
                metric = _parse_int(sr.metric, 10)
                nh_type = sr.nexthop_type or "-"
                nh_val = sr.nexthop_ip_address or sr.nexthop or "-"
                nh_display = f"{nh_type}: {nh_val}" if nh_type not in ("-", "none") and nh_val != "-" else (nh_type if nh_type != "-" else nh_val)
                candidates.append(
                    {
                        "virtual_router": router_name,
                        "type": "Static",
                        "route_name": sr.name or "-",
                        "destination": str(net),
                        "prefix_len": net.prefixlen,
                        "next_hop": nh_display,
                        "interface": sr.interface or "-",
                        "ad": ad,
                        "metric": metric,
                        "_sort": (-net.prefixlen, ad, metric),
                    }
                )

    for vr in config.virtual_routers:
        vr_name = vr.name or "default"
        ad_map = vr.admin_dists or {}
        static_ad = _parse_int(ad_map.get("static"), 10)
        _eval_router(vr_name, vr.interfaces or [], vr.static_routes or [], static_ad)

    for lr in config.logical_routers:
        lr_name = lr.name or "default"
        for vrf in lr.vrfs or []:
            vrf_label = f"{lr_name}/{vrf.name}" if vrf.name else lr_name
            vrf_intfs = _extract_raw_interfaces(vrf.raw_extra or {})
            _eval_router(vrf_label, vrf_intfs, vrf.static_routes or [], 10)

    candidates.sort(key=lambda c: c["_sort"])
    for cand in candidates:
        cand.pop("_sort", None)

    return {
        "valid": True,
        "vendor": "palo_alto",
        "dest_ip": str(target),
        "winner": candidates[0] if candidates else None,
        "candidates": candidates,
        "virtual_routers": sorted(vr_names),
    }


def lookup_cisco_asa_route(
    config: CiscoASAConfig,
    dest_ip: str,
    *,
    derived: ASADerivedViews | None = None,
    context: str | None = None,
) -> dict[str, Any]:
    """Perform LPM route lookup across Cisco ASA connected interfaces and static routes."""
    raw_ip = (dest_ip or "").strip()
    try:
        target = ip_address(raw_ip)
    except ValueError:
        return {"valid": False, "vendor": "cisco_asa", "error": f"Invalid IP address: '{raw_ip}'."}

    ctx_filter = (context or "").strip()
    ctx_set: set[str] = set()
    candidates: list[dict[str, Any]] = []

    for iface in getattr(config, "interfaces", ()) or ():
        ctx_label = iface.source_context or "global"
        ctx_set.add(ctx_label)
        if ctx_filter and ctx_filter.lower() != "all" and ctx_label.lower() != ctx_filter.lower():
            continue
        if getattr(iface, "shutdown", False):
            continue
        if (getattr(iface, "administrative_state", "") or "").strip().lower() == "down":
            continue

        iface_label = iface.nameif or iface.name
        ip_specs: list[str] = []
        if iface.ip and iface.mask:
            ip_specs.append(f"{iface.ip} {iface.mask}")
        elif iface.ip:
            ip_specs.append(iface.ip)
        for ip6 in getattr(iface, "ipv6_addresses", ()) or ():
            if getattr(ip6, "address", None):
                ip_specs.append(ip6.address)

        for spec in ip_specs:
            net = _parse_network(spec)
            if net is None or net.version != target.version:
                continue
            if target in net:
                candidates.append(
                    {
                        "context": ctx_label,
                        "virtual_router": ctx_label,
                        "type": "Connected",
                        "destination": str(net),
                        "prefix_len": net.prefixlen,
                        "gateway": "Directly Connected",
                        "interface": iface_label,
                        "ad": 0,
                        "metric": 0,
                        "_sort": (-net.prefixlen, 0, 0),
                    }
                )

    route_rows = list(derived.routes.routes) if derived is not None else []
    if not route_rows and getattr(config, "static_routes", None):
        from fwmigrate.vendors.cisco_asa.relationships.routing import build_routing_relationships
        from fwmigrate.vendors.cisco_asa.relationships.references import build_asa_reference_index
        from fwmigrate.vendors.cisco_asa.transform.routes import transform_routes

        refs = build_asa_reference_index(config)
        routing_rel = build_routing_relationships(config, refs)
        route_rows = list(transform_routes(config, routing_rel).routes)

    for route in route_rows:
        ctx_label = route.source_context or "global"
        ctx_set.add(ctx_label)
        if ctx_filter and ctx_filter.lower() != "all" and ctx_label.lower() != ctx_filter.lower():
            continue
        net = _parse_network(route.normalized_destination)
        if net is None or net.version != target.version:
            continue
        if target in net:
            ad = int(route.effective_administrative_distance)
            gateway = route.resolved_gateway or route.gateway or ("Tunneled" if route.tunneled else "-")
            candidates.append(
                {
                    "context": ctx_label,
                    "virtual_router": ctx_label,
                    "type": "Tunneled" if route.tunneled else "Static",
                    "destination": str(net),
                    "prefix_len": net.prefixlen,
                    "gateway": gateway,
                    "interface": route.interface or "-",
                    "ad": ad,
                    "metric": 0,
                    "_sort": (-net.prefixlen, ad, 0),
                }
            )

    candidates.sort(key=lambda c: c["_sort"])
    for cand in candidates:
        cand.pop("_sort", None)

    return {
        "valid": True,
        "vendor": "cisco_asa",
        "dest_ip": str(target),
        "winner": candidates[0] if candidates else None,
        "candidates": candidates,
        "contexts": sorted(ctx_set or {"global"}),
    }
