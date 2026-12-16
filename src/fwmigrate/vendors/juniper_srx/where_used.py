"""Where-used search over Juniper's context-scoped source model and dependencies."""

from __future__ import annotations

import ipaddress
from typing import Any

from fwmigrate.analysis.objects.ip_match import (
    parse_where_used_query,
    query_matches_ip_text,
    query_matches_name,
)
from .dependency_graph import build_juniper_dependency_graph


def _scope(context: Any) -> str:
    return "root" if context.context_type == "root" else f"{context.context_type} {context.name}"


def _query_match(query: Any, value: str | None) -> str | None:
    if not value:
        return None
    if ":" in query.raw:
        try:
            target = ipaddress.ip_network(query.raw, strict=False)
            candidate = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        if candidate.version != 6 or not candidate.overlaps(target):
            return None
        return "exact IP/subnet match" if candidate == target else "overlapping IP range"
    if query.mode == "name":
        return query_matches_name(query, value)
    match = query_matches_ip_text(query, value)
    if match:
        return match
    # The shared where-used parser is IPv4 based. Preserve the shared path for
    # IPv4 and add exact/overlap IPv6 handling locally for Junos address books.
    try:
        candidate = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    try:
        target = ipaddress.ip_network(query.raw, strict=False)
    except ValueError:
        return None
    if candidate.version != target.version or not candidate.overlaps(target):
        return None
    return "exact IP/subnet match" if candidate == target else "overlapping IP range"


def search_juniper_where_used(analysis: Any, query_text: str) -> dict[str, Any]:
    """Find direct objects and configured reference sites without merging scopes."""
    query = parse_where_used_query(query_text)
    config = analysis.config
    address_rows: list[dict[str, Any]] = []
    object_names: dict[tuple[str, str], set[str]] = {}
    memberships: list[tuple[str, str, str, str]] = []

    for context in config.iter_contexts():
        scope = _scope(context)
        for book in context.address_books.values():
            book_scope = f"{scope} / address-book {book.name}"
            for address in book.addresses.values():
                range_value = (f"{address.range_start}-{address.range_end}"
                               if address.range_start and address.range_end else None)
                values = (address.prefix, address.fqdn, range_value, address.wildcard)
                reasons = [f"name: {match}" for match in [_query_match(query, address.name)] if match]
                reasons.extend(f"{field}: {match}" for field, value in zip(
                    ("prefix", "fqdn", "range", "wildcard"), values
                ) if (match := _query_match(query, value)))
                if reasons:
                    identity = (book_scope, address.name)
                    object_names.setdefault((scope, "address"), set()).add(address.name)
                    address_rows.append({"kind": "Address", "name": address.name, "scope": book_scope,
                                         "value": address.prefix or address.fqdn or range_value or address.wildcard,
                                         "match_reason": "; ".join(dict.fromkeys(reasons)),
                                         "identity": identity[0] + ":" + identity[1]})
            for address_set in book.address_sets.values():
                reasons = [match for match in [_query_match(query, address_set.name)] if match]
                if reasons:
                    object_names.setdefault((scope, "address-set"), set()).add(address_set.name)
                    address_rows.append({"kind": "Address Set", "name": address_set.name, "scope": book_scope,
                                         "value": f"{len(address_set.members)} members",
                                         "match_reason": "; ".join(reasons), "identity": book_scope + ":" + address_set.name})
                for member in address_set.members:
                    memberships.append((scope, address_set.name, member.name, member.member_type))
        for app in context.applications.values():
            if match := _query_match(query, app.name):
                object_names.setdefault((scope, "application"), set()).add(app.name)
                address_rows.append({"kind": "Application", "name": app.name, "scope": scope,
                                     "value": None, "match_reason": match, "identity": scope + ":" + app.name})
        for app_set in context.application_sets.values():
            if match := _query_match(query, app_set.name):
                object_names.setdefault((scope, "application-set"), set()).add(app_set.name)
                address_rows.append({"kind": "Application Set", "name": app_set.name, "scope": scope,
                                     "value": f"{len(app_set.applications)} members", "match_reason": match,
                                     "identity": scope + ":" + app_set.name})
            for member in app_set.applications:
                memberships.append((scope, app_set.name, member,
                                    "application-set" if member in app_set.source_attributes.get("nested_application_sets", ())
                                    else "application"))

        for zone_name in context.zones:
            if match := _query_match(query, zone_name):
                object_names.setdefault((scope, "security-zone"), set()).add(zone_name)
                address_rows.append({"kind": "Security Zone", "name": zone_name, "scope": scope,
                                     "value": None, "match_reason": match, "identity": scope + ":" + zone_name})

        for intf_name, intf in context.interfaces.items():
            if match := _query_match(query, intf_name):
                object_names.setdefault((scope, "interface"), set()).add(intf_name)
                address_rows.append({"kind": "Interface", "name": intf_name, "scope": scope,
                                     "value": None, "match_reason": match, "identity": scope + ":" + intf_name})
            for unit_id, unit in (getattr(intf, "units", None) or {}).items():
                unit_name = f"{intf_name}.{unit_id}"
                unit_ips = [
                    str(val)
                    for addr in (getattr(unit, "addresses", None) or ())
                    if (val := getattr(addr, "address", None) or getattr(addr, "cidr", None))
                ]
                reasons = [f"name: {m}" for m in [_query_match(query, unit_name)] if m]
                reasons.extend(f"ip: {m}" for ip in unit_ips if (m := _query_match(query, ip)))
                if reasons:
                    object_names.setdefault((scope, "interface"), set()).add(unit_name)
                    address_rows.append({"kind": "Interface Unit", "name": unit_name, "scope": scope,
                                         "value": ", ".join(unit_ips) or None,
                                         "match_reason": "; ".join(dict.fromkeys(reasons)),
                                         "identity": scope + ":" + unit_name})

        if context.nat:
            for pool_kind, pools in (("Source NAT Pool", context.nat.source_pools),
                                     ("Destination NAT Pool", context.nat.destination_pools)):
                for pool_name, pool in (pools or {}).items():
                    pool_ips = [str(ip) for ip in (getattr(pool, "addresses", ()) or ())]
                    reasons = [f"name: {m}" for m in [_query_match(query, pool_name)] if m]
                    reasons.extend(f"address: {m}" for ip in pool_ips if (m := _query_match(query, ip)))
                    if reasons:
                        object_names.setdefault((scope, "nat-pool"), set()).add(pool_name)
                        address_rows.append({"kind": pool_kind, "name": pool_name, "scope": scope,
                                             "value": ", ".join(pool_ips) or None,
                                             "match_reason": "; ".join(dict.fromkeys(reasons)),
                                             "identity": scope + ":" + pool_name})

        for ri_name in (context.routing_instances or {}):
            if match := _query_match(query, ri_name):
                object_names.setdefault((scope, "routing-instance"), set()).add(ri_name)
                address_rows.append({"kind": "Routing Instance", "name": ri_name, "scope": scope,
                                     "value": None, "match_reason": match, "identity": scope + ":" + ri_name})

        if context.vpn:
            for gw_name, gw in (context.vpn.ike_gateways or {}).items():
                reasons = [f"name: {m}" for m in [_query_match(query, gw_name)] if m]
                if gw.address and (m := _query_match(query, gw.address)):
                    reasons.append(f"address: {m}")
                if reasons:
                    object_names.setdefault((scope, "ike-gateway"), set()).add(gw_name)
                    address_rows.append({"kind": "IKE Gateway", "name": gw_name, "scope": scope,
                                         "value": gw.address, "match_reason": "; ".join(dict.fromkeys(reasons)),
                                         "identity": scope + ":" + gw_name})
            for vpn_name, vpn in (context.vpn.ipsec_vpns or {}).items():
                if match := _query_match(query, vpn_name):
                    object_names.setdefault((scope, "ipsec-vpn"), set()).add(vpn_name)
                    address_rows.append({"kind": "IPSec VPN", "name": vpn_name, "scope": scope,
                                         "value": vpn.bind_interface, "match_reason": match,
                                         "identity": scope + ":" + vpn_name})

    # Expand address/application set usage upward by membership. The visited
    # identity includes context and type, so cycles terminate without leakage.
    changed = True
    while changed:
        changed = False
        for scope, parent, member, member_type in memberships:
            kind = "address-set" if member_type == "address-set" else "application-set" if member_type == "application-set" else None
            child_kind = kind or ("address" if member_type == "address" else "application")
            if member in object_names.get((scope, child_kind), set()):
                parent_kind = "address-set" if child_kind.startswith("address") else "application-set"
                bucket = object_names.setdefault((scope, parent_kind), set())
                if parent not in bucket:
                    bucket.add(parent)
                    changed = True
                    address_rows.append({"kind": "Address Set" if parent_kind == "address-set" else "Application Set",
                                         "name": parent, "scope": scope, "value": None,
                                         "match_reason": f"contains referenced member {member}",
                                         "identity": scope + ":" + parent})

    dependency_graph = build_juniper_dependency_graph(analysis.derived.dependencies)
    reference_rows = []
    target_kinds = {
        "address": {"address", "address-set"},
        "address-set": {"address-set"},
        "application": {"application", "application-set"},
        "application-set": {"application-set"},
    }
    for edge in dependency_graph.edges:
        dep_scope = edge.source[0]
        reference = str(edge.reference)
        expected = edge.expected_type.lower()
        matched_kind = next((kind for kind, values in target_kinds.items()
                             if any(value in expected for value in values)
                             and reference in object_names.get((dep_scope, kind), set())), None)
        reason = f"references matched {matched_kind} '{reference}'" if matched_kind else _query_match(query, reference)
        if not reason:
            continue
        reference_rows.append({
            "source_path": edge.source_path,
            "source_object": edge.source_object,
            "source_field": edge.source_field,
            "reference": reference,
            "scope": dep_scope,
            "resolution": edge.result,
            "source_identity": "|".join(value or "" for value in edge.source),
            "target_identity": "|".join(value or "" for value in edge.target) if edge.target else None,
            "candidate_target_identities": ["|".join(value or "" for value in item)
                                             for item in edge.candidate_targets],
            "reason": reason,
        })

    categories = [
        {"key": "objects_and_sets", "label": "Objects and Sets", "count": len(address_rows),
         "columns": ["kind", "name", "scope", "value", "match_reason", "identity"], "rows": address_rows},
        {"key": "configured_references", "label": "Configured References", "count": len(reference_rows),
         "columns": ["source_path", "source_object", "source_field", "reference", "scope", "resolution", "reason"],
         "rows": reference_rows},
    ]
    resolved = sorted({row["identity"] for row in address_rows})
    query_type = ("cidr" if "/" in query.raw else "ip") if ":" in query.raw else query.mode
    return {"vendor": "juniper_srx", "query": query.raw, "query_type": query_type,
            "resolved_objects": resolved, "total_matches": sum(item["count"] for item in categories),
            "categories": categories}


__all__ = ["search_juniper_where_used"]
