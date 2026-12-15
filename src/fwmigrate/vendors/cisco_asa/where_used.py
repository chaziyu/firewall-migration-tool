"""Cisco ASA global IP / object 'Where-Used' search across extracted source state."""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from fwmigrate.analysis.objects.ip_match import (
    ParsedQuery,
    parse_where_used_query,
    query_matches_ip_text,
    query_matches_name,
)
from .model.source import CiscoASAConfig


def _ctx_of(item: Any) -> str:
    return getattr(item, "source_context", None) or "global"


def _add_match(bucket: dict[str, dict[str, str]], ctx: str, name: str | None, reason: str) -> None:
    if not name:
        return
    bucket[ctx].setdefault(name, reason)


def _match_ref(query: ParsedQuery, ref: str | None, matched_names: dict[str, str]) -> str | None:
    if not ref:
        return None
    if ref in matched_names:
        return f"object '{ref}' ({matched_names[ref]})"
    direct = query_matches_ip_text(query, ref) or query_matches_name(query, ref)
    if direct:
        return f"'{ref}' ({direct})"
    return None


def search_cisco_asa_where_used(config: CiscoASAConfig, query_text: str) -> dict[str, Any]:
    """Resolve IP/CIDR/range/object references across Cisco ASA configuration layers."""
    query = parse_where_used_query(query_text)
    matched_by_ctx: dict[str, dict[str, str]] = defaultdict(dict)

    # 1. Name aliases & Network objects
    addr_rows: list[dict[str, Any]] = []
    for alias in getattr(config, "name_aliases", ()) or ():
        ctx = _ctx_of(alias)
        reasons: list[str] = []
        if r := query_matches_name(query, alias.name):
            reasons.append(r)
        if alias.ip_address and (r := query_matches_ip_text(query, alias.ip_address)):
            reasons.append(f"ip {alias.ip_address}: {r}")
        if reasons:
            reason_text = "; ".join(dict.fromkeys(reasons))
            _add_match(matched_by_ctx, ctx, alias.name, reason_text)
            addr_rows.append({
                "kind": "Name Alias",
                "name": alias.name,
                "context": ctx,
                "value": alias.ip_address,
                "members": None,
                "match_reason": reason_text,
            })

    for obj in getattr(config, "network_objects", ()) or ():
        ctx = _ctx_of(obj)
        reasons = []
        if r := query_matches_name(query, obj.name):
            reasons.append(r)
        if obj.value:
            if obj.type == "fqdn":
                if r := query_matches_name(query, obj.value):
                    reasons.append(f"fqdn {obj.value}: {r}")
            elif r := query_matches_ip_text(query, obj.value):
                reasons.append(f"{obj.type or 'value'} {obj.value}: {r}")
        if reasons:
            reason_text = "; ".join(dict.fromkeys(reasons))
            _add_match(matched_by_ctx, ctx, obj.name, reason_text)
            addr_rows.append({
                "kind": f"Network Object ({obj.type or 'unknown'})",
                "name": obj.name,
                "context": ctx,
                "value": obj.value,
                "members": None,
                "match_reason": reason_text,
            })

    # 2. Recursive upward expansion through network_groups (cycle-safe)
    group_reasons: dict[tuple[str, str], list[str]] = defaultdict(list)
    for grp in getattr(config, "network_groups", ()) or ():
        ctx = _ctx_of(grp)
        if r := query_matches_name(query, grp.name):
            group_reasons[(ctx, grp.name)].append(r)
            _add_match(matched_by_ctx, ctx, grp.name, r)
        for entry in getattr(grp, "member_entries", ()) or ():
            entry_type = entry.get("type") if isinstance(entry, dict) else getattr(entry, "type", None)
            val = entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", None)
            if entry_type in {"host", "inline_network"} and val:
                if r := query_matches_ip_text(query, str(val)):
                    msg = f"inline member {val}: {r}"
                    if msg not in group_reasons[(ctx, grp.name)]:
                        group_reasons[(ctx, grp.name)].append(msg)
                    _add_match(matched_by_ctx, ctx, grp.name, msg)

    changed = True
    while changed:
        changed = False
        for grp in getattr(config, "network_groups", ()) or ():
            ctx = _ctx_of(grp)
            ctx_matches = matched_by_ctx[ctx]
            members = [
                (entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", None))
                for entry in (getattr(grp, "member_entries", ()) or ())
            ] or list(getattr(grp, "members", ()) or ())
            for member in members:
                if member and member in ctx_matches:
                    msg = f"contains member '{member}' ({ctx_matches[member]})"
                    if msg not in group_reasons[(ctx, grp.name)]:
                        group_reasons[(ctx, grp.name)].append(msg)
                    if grp.name not in ctx_matches:
                        ctx_matches[grp.name] = msg
                        changed = True

    for grp in getattr(config, "network_groups", ()) or ():
        ctx = _ctx_of(grp)
        if (ctx, grp.name) in group_reasons:
            members = [
                (entry.get("value") if isinstance(entry, dict) else getattr(entry, "value", None))
                for entry in (getattr(grp, "member_entries", ()) or ())
            ] or list(getattr(grp, "members", ()) or ())
            addr_rows.append({
                "kind": "Network Group",
                "name": grp.name,
                "context": ctx,
                "value": f"{len(members)} members",
                "members": [m for m in members if m],
                "match_reason": "; ".join(dict.fromkeys(group_reasons[(ctx, grp.name)])),
            })

    # 3. NAT rules
    nat_rows: list[dict[str, Any]] = []
    for nat in getattr(config, "nat_rules", ()) or ():
        ctx = _ctx_of(nat)
        ctx_matches = matched_by_ctx[ctx]
        reasons = []
        if nat.name and (r := query_matches_name(query, nat.name)):
            reasons.append(f"nat name: {r}")
        for field_label, ref in (
            ("real_source", nat.real_source),
            ("mapped_source", nat.mapped_source),
            ("real_destination", nat.real_destination),
            ("mapped_destination", nat.mapped_destination),
            ("pat_pool", nat.pat_pool),
        ):
            if r := _match_ref(query, ref, ctx_matches):
                reasons.append(f"{field_label}: {r}")
        if reasons:
            nat_rows.append({
                "kind": f"NAT ({nat.section or 'rule'})",
                "name": nat.name or f"NAT #{nat.source_order}",
                "context": ctx,
                "external": nat.mapped_source or nat.mapped_destination,
                "mapped": nat.real_source or nat.real_destination,
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    # 4. Access Rules (ACLs)
    policy_rows: list[dict[str, Any]] = []
    for rule in getattr(config, "access_rules", ()) or ():
        ctx = _ctx_of(rule)
        ctx_matches = matched_by_ctx[ctx]
        reasons = []
        if rule.acl_name and (r := query_matches_name(query, rule.acl_name)):
            reasons.append(f"acl: {r}")
        src_val = rule.source_endpoint.value if rule.source_endpoint else None
        dst_val = rule.destination_endpoint.value if rule.destination_endpoint else None
        if r := _match_ref(query, src_val, ctx_matches):
            reasons.append(f"source: {r}")
        if r := _match_ref(query, dst_val, ctx_matches):
            reasons.append(f"destination: {r}")
        if reasons:
            policy_rows.append({
                "policy_id": rule.source_order,
                "name": rule.acl_name,
                "context": ctx,
                "srcaddr": [src_val] if src_val else [],
                "dstaddr": [dst_val] if dst_val else [],
                "action": rule.action,
                "status": "inactive" if rule.inactive else "active",
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    # 5. Static Routes
    route_rows: list[dict[str, Any]] = []
    for idx, route in enumerate(getattr(config, "static_routes", ()) or (), 1):
        ctx = _ctx_of(route)
        ctx_matches = matched_by_ctx[ctx]
        reasons = []
        dest_text = f"{route.destination} {route.mask}" if route.destination and route.mask else route.destination
        if route.destination and route.destination in ctx_matches:
            reasons.append(f"destination '{route.destination}' ({ctx_matches[route.destination]})")
        elif dest_text and (r := query_matches_ip_text(query, dest_text)):
            reasons.append(f"destination {dest_text}: {r}")
        if route.gateway:
            if r := _match_ref(query, route.gateway, ctx_matches):
                reasons.append(f"gateway: {r}")
        if route.interface and (r := query_matches_name(query, route.interface)):
            reasons.append(f"interface '{route.interface}': {r}")
        if reasons:
            route_rows.append({
                "route_id": idx,
                "context": ctx,
                "destination": dest_text,
                "gateway": route.gateway,
                "device": route.interface,
                "status": "active",
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    # 6. VPN & Interfaces
    vpn_iface_rows: list[dict[str, Any]] = []
    for iface in getattr(config, "interfaces", ()) or ():
        ctx = _ctx_of(iface)
        reasons = []
        if r := query_matches_name(query, iface.name):
            reasons.append(f"interface name: {r}")
        if iface.nameif and (r := query_matches_name(query, iface.nameif)):
            reasons.append(f"nameif '{iface.nameif}': {r}")
        if iface.ip and (r := query_matches_ip_text(query, iface.ip)):
            reasons.append(f"ip {iface.ip}: {r}")
        if reasons:
            vpn_iface_rows.append({
                "kind": "Interface",
                "name": iface.nameif or iface.name,
                "context": ctx,
                "endpoint_or_ip": iface.ip,
                "detail": iface.interface_type or iface.name,
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    for cmap in getattr(config, "crypto_maps", ()) or ():
        ctx = _ctx_of(cmap)
        ctx_matches = matched_by_ctx[ctx]
        reasons = []
        map_label = f"{cmap.map_name or cmap.name} #{cmap.sequence}" if cmap.sequence is not None else (cmap.map_name or cmap.name)
        if map_label and (r := query_matches_name(query, map_label)):
            reasons.append(f"crypto map: {r}")
        peers = list(cmap.peers or ([cmap.peer] if cmap.peer else ()))
        for peer in peers:
            if r := _match_ref(query, peer, ctx_matches):
                reasons.append(f"peer: {r}")
        if cmap.acl_name and (r := query_matches_name(query, cmap.acl_name)):
            reasons.append(f"crypto acl '{cmap.acl_name}': {r}")
        if reasons:
            vpn_iface_rows.append({
                "kind": "Crypto Map",
                "name": map_label or "crypto map",
                "context": ctx,
                "endpoint_or_ip": ", ".join(peers) or None,
                "detail": f"ACL: {cmap.acl_name or 'None'}",
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    for tg in getattr(config, "tunnel_groups", ()) or ():
        ctx = _ctx_of(tg)
        ctx_matches = matched_by_ctx[ctx]
        reasons = []
        if r := _match_ref(query, tg.name, ctx_matches):
            reasons.append(f"tunnel-group: {r}")
        if tg.peer_address and (r := _match_ref(query, tg.peer_address, ctx_matches)):
            reasons.append(f"peer: {r}")
        if reasons:
            vpn_iface_rows.append({
                "kind": "Tunnel Group",
                "name": tg.name,
                "context": ctx,
                "endpoint_or_ip": tg.peer_address or tg.name,
                "detail": tg.group_type or "tunnel-group",
                "match_reason": "; ".join(dict.fromkeys(reasons)),
            })

    categories = [
        {
            "key": "addresses_and_groups",
            "label": "Addresses & Groups",
            "count": len(addr_rows),
            "columns": ["kind", "name", "context", "value", "members", "match_reason"],
            "rows": addr_rows,
        },
        {
            "key": "nat_vip_pools",
            "label": "NAT / VIP / Pools",
            "count": len(nat_rows),
            "columns": ["kind", "name", "context", "external", "mapped", "match_reason"],
            "rows": nat_rows,
        },
        {
            "key": "policies",
            "label": "Access Rules (ACLs)",
            "count": len(policy_rows),
            "columns": ["policy_id", "name", "context", "srcaddr", "dstaddr", "action", "status", "match_reason"],
            "rows": policy_rows,
        },
        {
            "key": "static_routes",
            "label": "Static Routes",
            "count": len(route_rows),
            "columns": ["route_id", "context", "destination", "gateway", "device", "status", "match_reason"],
            "rows": route_rows,
        },
        {
            "key": "vpn_and_interfaces",
            "label": "VPN & Interfaces",
            "count": len(vpn_iface_rows),
            "columns": ["kind", "name", "context", "endpoint_or_ip", "detail", "match_reason"],
            "rows": vpn_iface_rows,
        },
    ]
    resolved_objects = sorted({name for ctx_map in matched_by_ctx.values() for name in ctx_map})
    total_matches = sum(cat["count"] for cat in categories)
    return {
        "vendor": "cisco_asa",
        "query": query.raw,
        "query_type": query.mode,
        "resolved_objects": resolved_objects,
        "total_matches": total_matches,
        "categories": categories,
    }
