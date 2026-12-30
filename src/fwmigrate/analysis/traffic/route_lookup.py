"""Configuration-only connected/static route candidate lookup; not a live FIB."""

from __future__ import annotations

from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network
from typing import Any

from fwmigrate.vendors.cisco_asa.derived import ASADerivedViews
from fwmigrate.vendors.cisco_asa.model.source import CiscoASAConfig
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
from fwmigrate.vendors.fortigate.relationships.references.scope import owned_vdom
from fwmigrate.vendors.fortigate.model.routing.static_route import route_has_internet_service, static_route_network, static_route_preference, static_route_zones
from fwmigrate.vendors.fortigate.exposure_context import ExposureContext
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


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


def _rank_configured(candidates, contexts, context_key):
    """Rank only inside one known forwarding context.

    A winner is a configured preference, never proof of installation. Keep
    ties explicit for consumers which must not choose an arbitrary egress.
    """
    candidates.sort(key=lambda row: (context_key(row), row["_sort"]))
    eligible = [row for row in candidates if row.get("effective_state") not in {"INELIGIBLE", "CONDITIONAL_ONLY"}]
    multiple = len(contexts | {context_key(row) for row in candidates}) > 1
    best = [] if multiple or not eligible else [row for row in eligible if row["_sort"] == eligible[0]["_sort"]]
    for row in candidates:
        row.pop("_sort", None)
    ambiguous = multiple or len({(row["type"], row["interface"], row.get("gateway") or row.get("next_hop")) for row in best}) > 1
    return best, ambiguous, multiple


def _gateway_evidence(gateway, lookup, *, destination, interface):
    """Follow an explicit IP dependency, bounded to eight lookups.

    Evidence only: a configured chain is not proof of recursive resolution
    support, adjacency or RIB installation. Never follow a default route to
    justify the route that depends on it, or choose among different paths.
    """
    visited = {str(destination)}
    chain = []
    for _ in range(8):
        try:
            address = ip_address(gateway)
        except (ValueError, TypeError):
            return "Unresolved gateway", chain
        if address.is_unspecified:
            return "Gateway not reported", chain
        key = str(address)
        if key in visited:
            return "Dependency loop", chain
        visited.add(key)
        result = lookup(key)
        best = result.get("best_candidates", [])
        if result.get("multiple_contexts") or result.get("ambiguous") or len(best) != 1:
            return "Ambiguous or missing gateway route", chain
        row = best[0]
        chain.append({"address": key, "prefix": row["destination"], "interface": row["interface"]})
        if row["type"] == "Connected":
            if interface not in {"", "-"} and interface != row["interface"]:
                return "Configured gateway uses a different interface", chain
            return ("Connected gateway evidence" if len(chain) == 1 else "Configured recursive dependency"), chain
        if not row["prefix_len"] or row["type"] != "Static" or row.get("effective_state") in {"CONDITIONAL", "CONDITIONAL_ONLY"}:
            return "Conditional or default gateway dependency", chain
        gateway = row.get("gateway_ip") or row.get("gateway")
    return "Dependency depth limit", chain


def _annotate_gateways(best, lookup, destination):
    # Bound total work independently of the number of equal-rank members.
    for row in best[:4]:
        gateway = row.get("gateway_ip")
        if not gateway or row["type"] not in {"Static", "SD-WAN"}:
            continue
        state, chain = _gateway_evidence(gateway, lambda ip: lookup(row, ip), destination=destination, interface=row["interface"])
        row["next_hop_state"] = state
        row["next_hop_evidence"] = chain


def _pa_scope(row):
    return pan_scope_identity(row.scope) if row.scope is not None else ""


def lookup_fortigate_route(
    config: FortiGateConfig,
    dest_ip: str,
    *,
    vdom: str | None = None,
    vrf: int | None = None,
    _resolve_dependencies: bool = True,
) -> dict[str, Any]:
    """Perform LPM route lookup across FortiGate connected interfaces and static routes."""
    raw_ip = (dest_ip or "").strip()
    try:
        target = ip_address(raw_ip)
    except ValueError:
        return {"valid": False, "vendor": "fortigate", "error": f"Invalid IP address: '{raw_ip}'."}

    vdom_filter = (vdom or "").strip()
    vdom_set: set[str] = set()
    routing_contexts: set[tuple[str, int]] = set()
    context = ExposureContext(config)
    unresolved = []
    addresses = {}
    groups = {}
    for addr in config.objects.addresses:
        if (owner := owned_vdom(addr)) is not None:
            addresses.setdefault((owner, addr.name), []).append(addr)
    for group in config.objects.address_groups:
        if (owner := owned_vdom(group)) is not None:
            groups.setdefault((owner, group.name), []).append(group)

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

    for iface in config.network.interfaces:
        iface_vdom = owned_vdom(iface)
        if iface_vdom is None:
            continue
        vdom_set.add(iface_vdom)
        if vdom_filter and vdom_filter.lower() != "all" and iface_vdom.lower() != vdom_filter.lower():
            continue
        if (iface.type or "").strip().lower() == "zone":
            continue
        iface_vrf = iface.vrf or 0
        if vrf is not None and iface_vrf != vrf:
            continue
        routing_contexts.add((iface_vdom, iface_vrf))
        if not context.active(iface):
            continue

        ip_candidates: list[str] = []
        if (iface.mode or "").lower() in {"dhcp", "pppoe"}:
            unresolved.append(f"Interface {iface_vdom}/{iface.name}: learned address/default route unverified")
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
                        "vrf": iface_vrf,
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

    for sr in config.routing.static_routes:
        sr_vdom = owned_vdom(sr)
        if sr_vdom is None:
            continue
        vdom_set.add(sr_vdom)
        if vdom_filter and vdom_filter.lower() != "all" and sr_vdom.lower() != vdom_filter.lower():
            continue
        if (sr.status or "enable").strip().lower() in ("disable", "disabled"):
            continue

        if (sr.address_family == "ipv4") != (target.version == 4):
            continue
        if route_has_internet_service(sr):
            nets = None
        elif sr.dstaddr:
            nets = networks(sr_vdom, sr.dstaddr, sr.address_family)
        else:
            net = static_route_network(sr)
            nets = [net] if net is not None else None
        if nets is None or any(net is None for net in nets):
            unresolved.append(f"Route #{sr.seq_num}: unresolved destination")
            continue
        nets = [net for net in nets if net.version == target.version and target in net]
        if sr.src and sr.src not in {"0.0.0.0 0.0.0.0", "0.0.0.0/0", "::/0"}:
            if nets:
                unresolved.append(f"Route #{sr.seq_num}: source-specific route")
            continue
        is_blackhole = (sr.blackhole or "").lower() == "enable"
        zones = static_route_zones(sr, config)
        paths = []
        if is_blackhole:
            paths = [("blackhole", "Blackhole", sr.vrf or 0, None)]
        elif zones:
            for sdwan in config.network.sdwan_settings:
                if owned_vdom(sdwan) != sr_vdom or sdwan.status == "disable":
                    continue
                for member in sdwan.members:
                    iface = context.interfaces.get((sr_vdom, member.interface))
                    if (member.zone or "virtual-wan-link") in zones and member.status != "disable" and iface and context.active(iface):
                        paths.append((iface.name, member.gateway or "Dynamic / unverified", iface.vrf or 0, member.priority))
            if not paths:
                if nets:
                    unresolved.append(f"Route #{sr.seq_num}: SD-WAN members unresolved")
                paths = [("-", "Unresolved SD-WAN", sr.vrf or 0, None)]
        elif sr.device:
            iface = context.interfaces.get((sr_vdom, sr.device))
            if iface is not None and not context.active(iface):
                continue
            if iface is None and nets:
                unresolved.append(f"Route #{sr.seq_num}: configured interface {sr.device} unresolved")
            paths = [(sr.device, sr.gateway or "-", (iface.vrf or 0) if iface is not None else (sr.vrf or 0), None)]
        else:
            paths = [("-", sr.gateway or "-", sr.vrf or 0, None)]
            if nets:
                unresolved.append(f"Route #{sr.seq_num}: egress unresolved")
        for iface_name, gateway, path_vrf, member_priority in dict.fromkeys(paths):
            if sr.vrf is not None and path_vrf != sr.vrf:
                if nets:
                    unresolved.append(f"Route #{sr.seq_num}: explicit VRF and egress VRF differ")
                continue
            if vrf is not None and path_vrf != vrf:
                continue
            routing_contexts.add((sr_vdom, path_vrf))
            for net in nets:
                dist, prio = static_route_preference(sr, zones)
                # Member priority applies to generated SD-WAN routes. Do not
                # treat SLA cost or a service-rule preference as a RIB metric.
                if zones and sr.priority is None and member_priority is not None:
                    prio = member_priority
                candidates.append({
                    "vdom": sr_vdom, "vrf": path_vrf, "member_priority": member_priority, "type": "Blackhole" if is_blackhole else "SD-WAN" if zones else "Static",
                    "destination": str(net), "prefix_len": net.prefixlen,
                    "gateway": gateway, "gateway_ip": gateway, "interface": iface_name,
                    "distance": dist, "priority": prio, "comment": sr.comment or "-",
                    "route_id": sr.seq_num, "sdwan_zones": zones,
                    "_sort": (-net.prefixlen, dist, prio),
                })

    best, ambiguous, multiple = _rank_configured(candidates, routing_contexts, lambda row: (row["vdom"], row["vrf"]))
    paths = sorted({c["interface"] for c in best if c["interface"] not in {"-", "blackhole"}})
    dynamic = any(
        (not vdom_filter or vdom_filter.lower() == "all" or (owned_vdom(row) or "").lower() == vdom_filter.lower())
        for row in (*config.routing.bgp_settings, *config.routing.ospf_settings, *config.routing.ospf_ipv6_settings, *config.routing.rip_settings)
    )
    ambiguous = ambiguous or bool(best and (best[0]["type"] == "SD-WAN" or best[0]["interface"] == "-"))
    if _resolve_dependencies:
        _annotate_gateways(best, lambda row, ip: lookup_fortigate_route(config, ip, vdom=row["vdom"], vrf=row["vrf"], _resolve_dependencies=False), target)

    active_pr = sum(
        1
        for pr in config.routing.policy_routes
        if (not vdom_filter or vdom_filter.lower() == "all" or (owned_vdom(pr) or "").lower() == vdom_filter.lower())
        and (pr.status or "enable").strip().lower() not in ("disable", "disabled")
    )

    return {
        "valid": True,
        "vendor": "fortigate",
        "dest_ip": str(target),
        "winner": best[0] if best else None,
        "candidates": candidates,
        "best_candidates": best,
        "multiple_contexts": multiple,
        "candidate_interfaces": paths,
        "selection_status": "unverified" if ambiguous or dynamic or unresolved or active_pr else "configured",
        "ambiguous": ambiguous,
        "dynamic_routing": dynamic,
        "unresolved_routes": list(dict.fromkeys(unresolved)),
        "active_policy_routes": active_pr,
        "vdoms": sorted(vdom_set or {"root"}),
    }


def _pa_interface_networks(config: PANOSConfig):
    iface_nets = {}
    down = {(_pa_scope(row), row.name) for row in config.network.interfaces if (row.link_state or "").strip().lower() == "down"}

    def _add(scope: str, name: str | None, ip_str: str | None) -> None:
        if not name:
            return
        net = _parse_network(ip_str)
        if net is not None and net.prefixlen:
            iface_nets.setdefault((scope, name.strip()), []).append(net)

    for iface in config.network.interfaces:
        if (iface.link_state or "").strip().lower() == "down":
            continue
        for ip_str in iface.ipv4_addresses or []:
            _add(_pa_scope(iface), iface.name, ip_str)
        for ip6 in iface.ipv6_addresses or []:
            if (ip6.enable or "yes").lower() != "no":
                _add(_pa_scope(iface), iface.name, ip6.address)

    for unit in config.network.interface_units:
        if (_pa_scope(unit), unit.parent) in down:
            continue
        for ip_str in unit.ipv4_addresses or []:
            _add(_pa_scope(unit), unit.name, ip_str)
        for ip6 in unit.ipv6_addresses or []:
            if (ip6.enable or "yes").lower() != "no":
                _add(_pa_scope(unit), unit.name, ip6.address)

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
    _resolve_dependencies: bool = True,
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

    routing_contexts: set[tuple[str, str]] = set()
    unresolved = []
    dynamic = False

    def _eval_router(router_name: str, router_scope: str, interfaces: list[str], static_routes: list[Any], static_ad: int, dynamic_configured: bool) -> None:
        nonlocal dynamic
        if router_name not in vr_names:
            vr_names.append(router_name)
        if vr_filter.lower() != "all" and router_name.lower() != vr_filter.lower():
            return

        routing_contexts.add((router_scope, router_name))
        dynamic = dynamic or dynamic_configured
        for iname in interfaces:
            for net in iface_nets.get((router_scope, iname.strip()), []):
                if net.version == target.version and target in net:
                    candidates.append(
                        {
                            "virtual_router": router_name,
                            "scope": router_scope,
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
                table = str(sr.route_table or "").strip().lower().replace("_", "-").replace(" ", "-")
                if table in {"no-install", "noinstall", "multicast"}:
                    continue
                if sr.interface and any(_pa_scope(iface) == router_scope and iface.name == sr.interface and (iface.link_state or "").lower() == "down" for iface in config.network.interfaces):
                    continue
                ad = _parse_int(sr.admin_distance, static_ad)
                metric = _parse_int(sr.metric, 10)
                nh_type = sr.nexthop_type or "-"
                nh_val = sr.nexthop_ip_address or sr.nexthop or "-"
                nh_display = f"{nh_type}: {nh_val}" if nh_type not in ("-", "none") and nh_val != "-" else (nh_type if nh_type != "-" else nh_val)
                discard = nh_type.lower() in {"discard", "blackhole", "reject"}
                conditional = bool((sr.path_monitor and sr.path_monitor.enabled != "no") or (sr.bfd_profile and sr.bfd_profile.lower() not in {"none", "disable", "disabled"}))
                if conditional or nh_type.lower() in {"next-vr", "next-router", "next-lr"} or (not sr.interface and not discard):
                    unresolved.append(f"Route {router_name}/{sr.name}: next-hop or monitored eligibility unverified")
                candidates.append(
                    {
                        "virtual_router": router_name,
                        "scope": router_scope,
                        "type": "Blackhole" if discard else "Static",
                        "effective_state": "CONDITIONAL" if conditional else "CONFIGURED",
                        "route_name": sr.name or "-",
                        "destination": str(net),
                        "prefix_len": net.prefixlen,
                        "next_hop": nh_display,
                        "gateway_ip": sr.nexthop_ip_address or (nh_val if nh_type.lower() == "ip-address" else None),
                        "interface": "blackhole" if discard else sr.interface or "-",
                        "ad": ad,
                        "metric": metric,
                        "_sort": (-net.prefixlen, ad, metric),
                    }
                )

    for vr in config.routing.virtual_routers:
        vr_name = vr.name or "default"
        ad_map = vr.admin_dists or {}
        static_ad = _parse_int(ad_map.get("static"), 10)
        _eval_router(vr_name, _pa_scope(vr), vr.interfaces or [], vr.static_routes or [], static_ad,
                     any(proto is not None and (proto.enable or "").lower() != "no" for proto in (vr.bgp, vr.ospf, vr.ospfv3, vr.rip)))

    for lr in config.routing.logical_routers:
        lr_name = lr.name or "default"
        for vrf in lr.vrfs or []:
            vrf_label = f"{lr_name}/{vrf.name}" if vrf.name else lr_name
            vrf_intfs = vrf.interfaces or _extract_raw_interfaces(vrf.raw_extra or {})
            _eval_router(vrf_label, _pa_scope(lr), vrf_intfs, vrf.static_routes or [], 10, bool(vrf.routing_protocol))

    best, ambiguous, multiple = _rank_configured(candidates, routing_contexts, lambda row: (row["scope"], row["virtual_router"]))
    if _resolve_dependencies:
        _annotate_gateways(best, lambda row, ip: lookup_paloalto_route(config, ip, virtual_router=row["virtual_router"], _resolve_dependencies=False), target)

    return {
        "valid": True,
        "vendor": "palo_alto",
        "dest_ip": str(target),
        "winner": best[0] if best else None,
        "candidates": candidates,
        "best_candidates": best,
        "multiple_contexts": multiple,
        "ambiguous": ambiguous,
        "dynamic_routing": dynamic,
        "unresolved_routes": list(dict.fromkeys(unresolved)),
        "selection_status": "unverified" if ambiguous or dynamic or unresolved else "configured",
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
    routing_contexts: set[str] = set()
    unresolved = []
    candidates: list[dict[str, Any]] = []

    for iface in getattr(config, "interfaces", ()) or ():
        ctx_label = iface.source_context or "global"
        ctx_set.add(ctx_label)
        if ctx_filter and ctx_filter.lower() != "all" and ctx_label.lower() != ctx_filter.lower():
            continue
        routing_contexts.add(ctx_label)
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
        routing_contexts.add(ctx_label)
        net = _parse_network(route.normalized_destination)
        if net is None or net.version != target.version:
            continue
        if target in net:
            if route.tunneled:
                # A separate default used by traffic from a terminating VPN.
                # Destination-only input cannot establish that applicability.
                unresolved.append(f"Context {ctx_label}: tunneled VPN default is conditional")
            matching = [iface for iface in config.network.interfaces if (iface.source_context or "global") == ctx_label and route.interface in {iface.name, iface.nameif}]
            if matching and all(iface.shutdown or (iface.administrative_state or "").lower() == "down" for iface in matching):
                continue
            if not matching or route.track_id is not None:
                unresolved.append(f"Context {ctx_label}: route {net} interface or tracked eligibility unverified")
            ad = int(route.effective_administrative_distance)
            gateway = route.resolved_gateway or route.gateway or ("Tunneled" if route.tunneled else "-")
            candidates.append(
                {
                    "context": ctx_label,
                    "virtual_router": ctx_label,
                    "type": "Tunneled" if route.tunneled else "Static",
                    "effective_state": "CONDITIONAL_ONLY" if route.tunneled else "CONDITIONAL" if route.track_id is not None else "CONFIGURED",
                    "destination": str(net),
                    "prefix_len": net.prefixlen,
                    "gateway": gateway,
                    "interface": route.interface or "-",
                    "ad": ad,
                    "metric": 0,
                    "_sort": (-net.prefixlen, ad, 0),
                }
            )

    best, ambiguous, multiple = _rank_configured(candidates, routing_contexts, lambda row: row["context"])
    dynamic = bool(config.dynamic_routing or config.bgp_processes)
    return {
        "valid": True,
        "vendor": "cisco_asa",
        "dest_ip": str(target),
        "winner": best[0] if best else None,
        "candidates": candidates,
        "best_candidates": best,
        "multiple_contexts": multiple,
        "ambiguous": ambiguous,
        "dynamic_routing": dynamic,
        "unresolved_routes": list(dict.fromkeys(unresolved)),
        "selection_status": "unverified" if ambiguous or dynamic or unresolved else "configured",
        "contexts": sorted(ctx_set or {"global"}),
    }
