"""Palo Alto PAN-OS global IP / object 'Where-Used' search across extracted source state."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from fwmigrate.analysis.objects.ip_index import IPIntervalIndex
from fwmigrate.source_reporting.address_presentation import address_object_id
from fwmigrate.analysis.objects.ip_match import (
    ParsedQuery,
    parse_where_used_query,
    query_matches_ip_text,
    query_matches_name,
)
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from .identity import source_identity
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity
from .relationships import build_relationship_result
from .relationships.dependencies.graph import node_key, parse_node_key


def _scope_str(scope: PANSourceScope | None) -> str:
    return pan_scope_identity(scope) if scope else "<unscoped>"


def _get_pa_ip_index(config: PANOSConfig, derived_cache=None, cache_key=None) -> tuple[IPIntervalIndex, list[tuple[int, str, str]]]:
    def _build() -> tuple[IPIntervalIndex, list[tuple[int, str, str]]]:
        records: list[tuple[int, str]] = []
        meta: list[tuple[int, str, str]] = []
        for idx, addr in enumerate(config.objects.addresses):
            if addr.ip_netmask:
                records.append((idx, addr.ip_netmask))
            if addr.ip_range:
                records.append((idx, addr.ip_range))
            if addr.ip_wildcard:
                records.append((idx, addr.ip_wildcard))
            meta.append((idx, (addr.name or "").lower(), (addr.fqdn or "").lower()))
        return IPIntervalIndex.build(records), meta

    if derived_cache is not None and cache_key is not None:
        return derived_cache.get_or_build_derived(*cache_key, "palo_alto.where_used.ip", _build)
    return _build()


def _match_refs(
    query: ParsedQuery,
    refs: list[str] | tuple[str, ...] | None,
    *,
    owner: Any,
    field: str,
    resolution_index: dict[tuple[Any, ...], tuple[Any, ...]],
    matched_source_record_ids: set[int],
) -> list[str]:
    reasons: list[str] = []
    for ref in refs or ():
        owner_id = getattr(owner, "source_record_id", None)
        owner_key = ("record", owner_id) if owner_id is not None else ("identity", source_identity(owner))
        resolutions = resolution_index.get((*owner_key, field, ref), ())
        resolved_hit = next(
            (
                item
                for item in resolutions
                if item.status == "RESOLVED"
                and item.target_source_record_id in matched_source_record_ids
            ),
            None,
        )
        if resolved_hit is not None:
            reasons.append(f"object '{ref}' (resolved dependency)")
            continue

        # A configured object name with a known non-resolved relationship must
        # not turn into a false Where Used hit through name-only matching.
        ip_hit = query_matches_ip_text(query, ref) if ("." in ref or ":" in ref) else None
        direct = ip_hit or (None if resolutions else query_matches_name(query, ref))
        if direct:
            reasons.append(f"'{ref}' ({direct})")
    return reasons


def _dict_strings(mapping: dict[str, Any] | None) -> list[str]:
    if not isinstance(mapping, dict):
        return []
    out: list[str] = []
    for value in mapping.values():
        if isinstance(value, str) and value.strip():
            out.append(value.strip())
        elif isinstance(value, dict):
            out.extend(_dict_strings(value))
    return out


def search_paloalto_where_used(
    config: PANOSConfig,
    query_text: str,
    *,
    relationships=None,
    derived_cache=None,
    cache_key=None,
) -> dict[str, Any]:
    """Resolve IP/CIDR/range/object references across Palo Alto PAN-OS configuration layers."""
    if relationships is None:
        build = lambda: build_relationship_result(config)
        relationships = (
            derived_cache.get_or_build_derived(*cache_key, "palo_alto.relationships", build)
            if derived_cache is not None and cache_key is not None
            else build()
        )
    resolution_index: dict[tuple[Any, ...], list[Any]] = defaultdict(list)
    for item in relationships.reference_resolutions:
        owner_key = (
            ("record", item.owner_source_record_id)
            if item.owner_source_record_id is not None
            else ("identity", item.owner_identity)
        )
        resolution_index[(*owner_key, item.owner_field, item.reference_name)].append(item)
    canonical_resolution_index = {key: tuple(items) for key, items in resolution_index.items()}
    query = parse_where_used_query(query_text)
    matched_by_scope: dict[str, dict[str, str]] = defaultdict(dict)
    matched_source_record_ids: set[int] = set()

    def record_match(scope_obj: PANSourceScope | None, name: str | None, reason: str) -> None:
        if not name:
            return
        sc = _scope_str(scope_obj)
        matched_by_scope[sc].setdefault(name, reason)

    # 1. Direct address matches
    addr_rows: list[dict[str, Any]] = []
    ip_index, addr_meta = _get_pa_ip_index(config, derived_cache, cache_key)
    if query.mode in {"ip", "cidr", "range"}:
        ip_hits = set(ip_index.query_ip(query.raw))
        needle = query.needle_lower
        candidate_indices = sorted(
            idx for idx, name_low, fqdn_low in addr_meta
            if idx in ip_hits or (needle and (needle in name_low or needle in fqdn_low))
        )
        candidate_addrs = [config.objects.addresses[idx] for idx in candidate_indices]
    else:
        candidate_addrs = config.objects.addresses

    for addr in candidate_addrs:
        sc = _scope_str(addr.scope)
        reasons: list[str] = []
        if addr.name and (r := query_matches_name(query, addr.name)):
            reasons.append(r)
        for field_label, val in (
            ("ip-netmask", addr.ip_netmask),
            ("ip-range", addr.ip_range),
            ("ip-wildcard", addr.ip_wildcard),
        ):
            if val and (r := query_matches_ip_text(query, val)):
                reasons.append(f"{field_label} {val}: {r}")
        if addr.fqdn and (r := query_matches_name(query, addr.fqdn)):
            reasons.append(f"fqdn {addr.fqdn}: {r}")
        if reasons:
            reason_text = "; ".join(dict.fromkeys(reasons))
            record_match(addr.scope, addr.name, reason_text)
            if addr.source_record_id is not None:
                matched_source_record_ids.add(addr.source_record_id)
            addr_rows.append({
                "kind": "Address",
                "name": addr.name,
                "scope": sc,
                "value": addr.ip_netmask or addr.ip_range or addr.ip_wildcard or addr.fqdn,
                "members": None,
                "match_reason": reason_text,
            })

    # 2. Recursive upward address-group expansion (cycle-safe)
    group_reasons: dict[tuple[str, str, int | None], list[str]] = defaultdict(list)
    for grp in config.objects.address_groups:
        sc = _scope_str(grp.scope)
        if grp.name and (r := query_matches_name(query, grp.name)):
            group_reasons[(sc, grp.name, grp.source_record_id)].append(r)
            record_match(grp.scope, grp.name, r)
            if grp.source_record_id is not None:
                matched_source_record_ids.add(grp.source_record_id)

    matched_names = {scope: set(names) for scope, names in matched_by_scope.items()}
    seed_ids = [
        node_key("address", _scope_str(item.scope), item.name, item.source_record_id)
        for item in config.objects.addresses
        if item.name and item.name in matched_names.get(_scope_str(item.scope), set())
    ]
    seed_ids.extend(
        node_key("address-group", _scope_str(item.scope), item.name, item.source_record_id)
        for item in config.objects.address_groups
        if item.name and item.name in matched_names.get(_scope_str(item.scope), set())
    )
    graph = relationships.dependency_graph
    reachable_groups: set[str] = set()
    if seed_ids:
        deps_per_seed = graph.dependencies(
            seed_ids,
            direction="reverse",
            edge_types=("address", "address-group"),
        )
        for deps in deps_per_seed:
            for dep_id in deps:
                family, _sc_dep, _name_dep, _record_id = parse_node_key(dep_id)
                if family == "address-group":
                    reachable_groups.add(dep_id)
        seed_set = set(seed_ids)
        for grp in config.objects.address_groups:
            if not grp.name:
                continue
            sc = _scope_str(grp.scope)
            group_id = node_key("address-group", sc, grp.name, grp.source_record_id)
            if group_id not in reachable_groups:
                continue
            for child_id, _family, field, status in graph.forward_references(group_id):
                if field != "static_members" or status != "resolved":
                    continue
                if child_id not in seed_set and child_id not in reachable_groups:
                    continue
                _family, _scope, member_name, _record_id = parse_node_key(child_id)
                msg = f"contains member '{member_name}' (resolved dependency)"
                group_reasons[(sc, grp.name, grp.source_record_id)].append(msg)
                record_match(grp.scope, grp.name, msg)

    for grp in config.objects.address_groups:
        sc = _scope_str(grp.scope)
        group_key = (sc, grp.name, grp.source_record_id)
        if grp.name and group_key in group_reasons:
            addr_rows.append({
                "kind": "Address Group",
                "name": grp.name,
                "scope": sc,
                "value": f"{len(grp.static_members or ())} members",
                "members": list(grp.static_members or ()),
                "match_reason": "; ".join(dict.fromkeys(group_reasons[group_key])),
            })

    # 3. NAT Rules
    nat_rows: list[dict[str, Any]] = []
    for nat in config.nat.rules:
        sc = _scope_str(nat.scope)
        reasons = []
        if nat.name and (r := query_matches_name(query, nat.name)):
            reasons.append(f"nat rule name: {r}")
        for label, refs in (("source", nat.source), ("destination", nat.destination)):
            for reason in _match_refs(
                query, refs, owner=nat, field=label, resolution_index=canonical_resolution_index,
                matched_source_record_ids=matched_source_record_ids,
            ):
                reasons.append(f"{label}: {reason}")
        translated_refs: list[str] = []
        st = nat.source_translation
        if st is not None:
            translated_refs.extend(getattr(st, "translated_addresses", None) or ())
            if getattr(st, "translated_address", None):
                translated_refs.append(st.translated_address)
            if getattr(st, "ip", None):
                translated_refs.append(st.ip)
        if nat.destination_translation and nat.destination_translation.translated_address:
            translated_refs.append(nat.destination_translation.translated_address)
        if nat.dynamic_destination_translation and nat.dynamic_destination_translation.translated_addresses:
            translated_refs.extend(nat.dynamic_destination_translation.translated_addresses)
        for reason in _match_refs(
            query, translated_refs, owner=nat, field="translated_address", resolution_index=canonical_resolution_index,
            matched_source_record_ids=matched_source_record_ids,
        ):
            reasons.append(f"translated: {reason}")
        if reasons:
            nat_rows.append({
                "kind": "NAT Rule",
                "name": nat.name,
                "scope": sc,
                "source": list(nat.source or ()),
                "destination": list(nat.destination or ()),
                "translated": translated_refs,
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    application_rows: list[dict[str, Any]] = []
    for section, kind, objects in (
        ("applications", "Application", config.objects.custom_applications),
        ("application_groups", "Application group", config.objects.application_groups),
    ):
        for item in objects:
            if item.name and (reason := query_matches_name(query, item.name)):
                application_rows.append({
                    "kind": kind, "name": item.name, "scope": _scope_str(item.scope),
                    "match_reason": reason,
                    "navigation": {"section": section, "id": address_object_id(("palo_alto", *source_identity(item)))},
                })

    # 4. Security Policies
    policy_rows: list[dict[str, Any]] = []
    for rule in config.firewall.security_rules:
        sc = _scope_str(rule.scope)
        reasons = []
        if rule.name and (r := query_matches_name(query, rule.name)):
            reasons.append(f"rule name: {r}")
        for label, refs in (("source", rule.source), ("destination", rule.destination)):
            for reason in _match_refs(
                query, refs, owner=rule, field=label, resolution_index=canonical_resolution_index,
                matched_source_record_ids=matched_source_record_ids,
            ):
                reasons.append(f"{label}: {reason}")
        for ref in rule.application or ():
            if reason := query_matches_name(query, ref):
                reasons.append(f"application '{ref}': {reason}")
        if reasons:
            policy_rows.append({
                "name": rule.name,
                "scope": sc,
                "from_zones": list(rule.from_zones or ()),
                "to_zones": list(rule.to_zones or ()),
                "source": list(rule.source or ()),
                "destination": list(rule.destination or ()),
                "action": rule.action,
                "disabled": rule.disabled,
                "match_reason": "; ".join(dict.fromkeys(reasons)),
                "navigation": {"section": "policies", "id": address_object_id(("palo_alto", "policy", *source_identity(rule)))},
            })

    # 5. Static Routes (Virtual Routers & Logical Routers)
    route_rows: list[dict[str, Any]] = []

    def check_routes(router_name: str | None, router_scope: PANSourceScope | None, routes: list[Any] | None) -> None:
        sc = _scope_str(router_scope)
        for route in routes or ():
            reasons = []
            if route.name and (r := query_matches_name(query, route.name)):
                reasons.append(f"route name: {r}")
            if route.destination and (r := query_matches_ip_text(query, route.destination)):
                reasons.append(f"destination {route.destination}: {r}")
            for nh_label, nh_val in (("nexthop-ip", route.nexthop_ip_address), ("nexthop", route.nexthop)):
                if nh_val and (r := query_matches_ip_text(query, nh_val)):
                    reasons.append(f"{nh_label} {nh_val}: {r}")
            if route.interface and (r := query_matches_name(query, route.interface)):
                reasons.append(f"interface '{route.interface}': {r}")
            if reasons:
                route_rows.append({
                    "route_id": route.name,
                    "scope": sc,
                    "router": router_name,
                    "destination": route.destination,
                    "gateway": route.nexthop_ip_address or route.nexthop,
                    "device": route.interface,
                    "match_reason": "; ".join(dict.fromkeys(reasons)),
                })

    for vr in config.routing.virtual_routers:
        check_routes(vr.name, vr.scope, vr.static_routes)
    for lr in config.routing.logical_routers:
        for vrf in lr.vrfs or ():
            check_routes(f"{lr.name}/{vrf.name}" if vrf.name else lr.name, lr.scope, vrf.static_routes)

    # 6. VPN & Interfaces
    vpn_iface_rows: list[dict[str, Any]] = []
    for iface in (*config.network.interfaces, *config.network.interface_units):
        sc = _scope_str(iface.scope)
        reasons = []
        if iface.name and (r := query_matches_name(query, iface.name)):
            reasons.append(f"interface name: {r}")
        for ip_val in iface.ipv4_addresses or ():
            if r := query_matches_ip_text(query, ip_val):
                reasons.append(f"ip {ip_val}: {r}")
        if reasons:
            vpn_iface_rows.append({
                "kind": "Interface",
                "name": iface.name,
                "scope": sc,
                "endpoint_or_ip": ", ".join(iface.ipv4_addresses or ()) or None,
                "detail": iface.interface_family,
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    for gw in config.vpn.ike_gateways:
        sc = _scope_str(gw.scope)
        reasons = []
        if gw.name and (r := query_matches_name(query, gw.name)):
            reasons.append(f"ike-gateway: {r}")
        if gw.peer_address and (r := query_matches_ip_text(query, gw.peer_address)):
            reasons.append(f"peer {gw.peer_address}: {r}")
        if gw.local_ip and (r := query_matches_ip_text(query, gw.local_ip)):
            reasons.append(f"local-ip {gw.local_ip}: {r}")
        if gw.local_interface and (r := query_matches_name(query, gw.local_interface)):
            reasons.append(f"local-interface '{gw.local_interface}': {r}")
        if reasons:
            vpn_iface_rows.append({
                "kind": "IKE Gateway",
                "name": gw.name,
                "scope": sc,
                "endpoint_or_ip": gw.peer_address,
                "detail": f"Interface: {gw.local_interface or 'Not reported'}",
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    for tunnel in config.vpn.ipsec_tunnels:
        sc = _scope_str(tunnel.scope)
        reasons = []
        if tunnel.name and (r := query_matches_name(query, tunnel.name)):
            reasons.append(f"ipsec-tunnel: {r}")
        if tunnel.tunnel_interface and (r := query_matches_name(query, tunnel.tunnel_interface)):
            reasons.append(f"tunnel-interface '{tunnel.tunnel_interface}': {r}")
        if tunnel.tunnel_monitor_destination_ip and (
            r := query_matches_ip_text(query, tunnel.tunnel_monitor_destination_ip)
        ):
            reasons.append(f"monitor-dst {tunnel.tunnel_monitor_destination_ip}: {r}")
        for proxy in tunnel.proxy_ids or ():
            if proxy.local and (r := query_matches_ip_text(query, proxy.local)):
                reasons.append(f"proxy-id '{proxy.name or ''}' local {proxy.local}: {r}")
            if proxy.remote and (r := query_matches_ip_text(query, proxy.remote)):
                reasons.append(f"proxy-id '{proxy.name or ''}' remote {proxy.remote}: {r}")
        if reasons:
            vpn_iface_rows.append({
                "kind": "IPsec Tunnel",
                "name": tunnel.name,
                "scope": sc,
                "endpoint_or_ip": tunnel.tunnel_interface,
                "detail": f"Gateways: {', '.join(tunnel.ike_gateways or ()) or 'None'}",
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    for gre in config.network.gre_tunnels:
        sc = _scope_str(gre.scope)
        reasons = []
        if gre.name and (r := query_matches_name(query, gre.name)):
            reasons.append(f"gre-tunnel: {r}")
        if gre.tunnel_interface and (r := query_matches_name(query, gre.tunnel_interface)):
            reasons.append(f"tunnel-interface '{gre.tunnel_interface}': {r}")
        for label, addr_dict in (("local", gre.local_address), ("peer", gre.peer_address)):
            for candidate in _dict_strings(addr_dict):
                if r := query_matches_ip_text(query, candidate):
                    reasons.append(f"{label} {candidate}: {r}")
        if reasons:
            vpn_iface_rows.append({
                "kind": "GRE Tunnel",
                "name": gre.name,
                "scope": sc,
                "endpoint_or_ip": ", ".join(_dict_strings(gre.peer_address)) or gre.tunnel_interface,
                "detail": f"Interface: {gre.tunnel_interface or 'Not reported'}",
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    categories = [
        {
            "key": "applications", "label": "Applications & Groups", "count": len(application_rows),
            "columns": ["kind", "name", "scope", "match_reason"], "rows": application_rows,
        },
        {
            "key": "addresses_and_groups",
            "label": "Addresses & Groups",
            "count": len(addr_rows),
            "columns": ["kind", "name", "scope", "value", "members", "match_reason"],
            "rows": addr_rows,
        },
        {
            "key": "nat_vip_pools",
            "label": "NAT / VIP / IP Pools",
            "count": len(nat_rows),
            "columns": ["kind", "name", "scope", "source", "destination", "translated", "match_reason"],
            "rows": nat_rows,
        },
        {
            "key": "policies",
            "label": "Firewall / Security Policies",
            "count": len(policy_rows),
            "columns": ["name", "scope", "from_zones", "to_zones", "source", "destination", "action", "disabled", "match_reason"],
            "rows": policy_rows,
        },
        {
            "key": "static_routes",
            "label": "Static Routes",
            "count": len(route_rows),
            "columns": ["route_id", "scope", "router", "destination", "gateway", "device", "match_reason"],
            "rows": route_rows,
        },
        {
            "key": "vpn_and_interfaces",
            "label": "VPN & Interfaces",
            "count": len(vpn_iface_rows),
            "columns": ["kind", "name", "scope", "endpoint_or_ip", "detail", "match_reason"],
            "rows": vpn_iface_rows,
        },
    ]
    resolved_objects = sorted({name for sc_map in matched_by_scope.values() for name in sc_map})
    total_matches = sum(cat["count"] for cat in categories)
    return {
        "vendor": "palo_alto",
        "query": query.raw,
        "query_type": query.mode,
        "resolved_objects": resolved_objects,
        "total_matches": total_matches,
        "categories": categories,
    }
