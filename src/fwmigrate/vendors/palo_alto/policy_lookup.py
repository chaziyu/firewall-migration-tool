"""Palo Alto PAN-OS 5-tuple Policy Match Simulator."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.objects.ip_index import IPIntervalIndex, WeakConfigObjectCache
from fwmigrate.analysis.objects.reference_graph import ReferenceGraphIndex
from fwmigrate.analysis.traffic.policy_shared import (
    contains_unresolved_member,
    ip_matches_literal,
    parse_port_specs,
    service_tokens_match,
)
from fwmigrate.vendors.palo_alto.model.config import PANOSConfig
from fwmigrate.vendors.palo_alto.model.common.scope import PANSourceScope, pan_scope_identity

_PAN_BUILTIN_SERVICES: dict[str, list[tuple[str, int, int]]] = {
    "SERVICE-HTTP": [("TCP", 80, 80)],
    "SERVICE-HTTPS": [("TCP", 443, 443)],
}
_RULEBASE_ORDER = {"pre": 0, "local": 1, "post": 2}


def _scope_label(scope: PANSourceScope | None) -> str:
    if scope is None:
        return "shared"
    return scope.vsys or scope.device_group or scope.name or pan_scope_identity(scope)


def _pan_scope_matches(item_scope: PANSourceScope | None, target_scope: str | None) -> bool:
    if not target_scope or target_scope.lower() == "all":
        return True
    if item_scope is None or item_scope.kind == "shared":
        return True
    target_low = target_scope.strip().lower()
    candidates = {
        (item_scope.name or "").lower(),
        (item_scope.vsys or "").lower(),
        (item_scope.device_group or "").lower(),
        pan_scope_identity(item_scope).lower(),
    }
    return target_low in candidates


def _pan_build_indexes(config: PANOSConfig, scope: str | None):
    addr_map: dict[str, list[Any]] = {}
    for addr in config.objects.addresses:
        if addr.name and _pan_scope_matches(addr.scope, scope):
            addr_map.setdefault(addr.name, []).append(addr)

    group_map: dict[str, list[str]] = {}
    for grp in config.objects.address_groups:
        if grp.name and _pan_scope_matches(grp.scope, scope):
            group_map[grp.name] = [m for m in (grp.static_members or []) if m]

    svc_specs: dict[str, list[tuple[str, int, int]]] = {k: list(v) for k, v in _PAN_BUILTIN_SERVICES.items()}
    for svc in config.objects.services:
        if not svc.name or not _pan_scope_matches(svc.scope, scope):
            continue
        specs: list[tuple[str, int, int]] = []
        if svc.tcp and svc.tcp.port:
            specs.extend(parse_port_specs(svc.tcp.port, "TCP", sep_regex=r"[\s,]+"))
        if svc.udp and svc.udp.port:
            specs.extend(parse_port_specs(svc.udp.port, "UDP", sep_regex=r"[\s,]+"))
        if svc.sctp and svc.sctp.port:
            specs.extend(parse_port_specs(svc.sctp.port, "SCTP", sep_regex=r"[\s,]+"))
        if specs:
            svc_specs[svc.name.upper()] = specs

    svc_groups: dict[str, list[str]] = {}
    for sg in config.objects.service_groups:
        if sg.name and _pan_scope_matches(sg.scope, scope):
            svc_groups[sg.name.upper()] = [m for m in (sg.members or []) if m]

    return addr_map, group_map, svc_specs, svc_groups


def _pan_addr_matches(
    query: str,
    members: list[str] | None,
    addr_map: dict[str, list[Any]],
    group_map: dict[str, list[str]],
    visited: set[str] | None = None,
) -> bool:
    q_clean = (query or "").strip()
    if not q_clean or q_clean.lower() in ("any", "all"):
        return True
    if not members:
        return True

    for member in members:
        name = (member or "").strip()
        if not name or name.lower() == "any":
            return True
        if q_clean.lower() == name.lower():
            return True
        seen = visited if visited is not None else set()
        if name in seen:
            continue
        next_seen = seen | {name}
        if name in group_map:
            if _pan_addr_matches(q_clean, group_map[name], addr_map, group_map, next_seen):
                return True
        for obj in addr_map.get(name, []):
            if obj.ip_netmask and ip_matches_literal(q_clean, obj.ip_netmask):
                return True
            if obj.ip_range and ip_matches_literal(q_clean, obj.ip_range):
                return True
            if obj.fqdn and q_clean.lower() in obj.fqdn.strip().lower():
                return True
        if ip_matches_literal(q_clean, name):
            return True
    return False


def _format_pan_nat_summary(rule: Any) -> tuple[str, str]:
    src_t = "None"
    if rule.source_translation is not None:
        st = rule.source_translation
        if getattr(st, "translated_addresses", None):
            src_t = f"{st.translation_type or 'src'}: {', '.join(st.translated_addresses)}"
        elif getattr(st, "translated_address", None):
            src_t = f"{st.translation_type or 'static'}: {st.translated_address}"
        elif getattr(st, "interface", None):
            src_t = f"{st.translation_type or 'interface'}: {st.interface}"
        else:
            src_t = st.translation_type or "Configured"

    dst_t = "None"
    if rule.destination_translation is not None:
        dt = rule.destination_translation
        dst_t = f"{dt.translated_address or '-'}{f':{dt.translated_port}' if dt.translated_port else ''}"
    elif rule.dynamic_destination_translation is not None:
        ddt = rule.dynamic_destination_translation
        addrs = ", ".join(ddt.translated_addresses or []) or "-"
        dst_t = f"{addrs}{f':{ddt.translated_port}' if ddt.translated_port else ''}"
    return src_t, dst_t


_PAN_LOOKUP_CACHE = WeakConfigObjectCache()


def _pan_build_lookup_bundle(config: PANOSConfig, scope: str | None) -> dict[str, Any]:
    cache = _PAN_LOOKUP_CACHE.get_or_build(config, dict)
    scope_key = (scope or "").strip().lower()
    if scope_key in cache:
        return cache[scope_key]

    addr_map, group_map, svc_specs, svc_groups = _pan_build_indexes(config, scope)
    records: list[tuple[int, str]] = []
    id_to_name: list[str] = []
    known_names: set[str] = set()
    always_candidate_names: set[str] = {"any", "all", ""}

    for name, objs in addr_map.items():
        known_names.add(name)
        for obj in objs:
            if obj.ip_netmask:
                id_to_name.append(name)
                records.append((len(id_to_name) - 1, obj.ip_netmask))
            if obj.ip_range:
                id_to_name.append(name)
                records.append((len(id_to_name) - 1, obj.ip_range))
            if obj.fqdn:
                always_candidate_names.add(name)

    nodes: list[tuple[str, str, str, str, bool]] = []
    edges: list[tuple[str, str, str, str, str]] = []
    for gname, members in group_map.items():
        known_names.add(gname)
        nodes.append((gname, scope_key, "address_group", gname, True))
        for m in members:
            edges.append((gname, m, "group_membership", "static_members", "resolved"))

    def _sort_rules(raw_rules: Any) -> list[Any]:
        return sorted(
            raw_rules,
            key=lambda r: (
                _RULEBASE_ORDER.get(r.rulebase_position or "local", 1),
                r.source_order if r.source_order is not None else 0,
            ),
        )

    bundle = {
        "addr_map": addr_map,
        "group_map": group_map,
        "svc_specs": svc_specs,
        "svc_groups": svc_groups,
        "ip_index": IPIntervalIndex.build(records),
        "id_to_name": id_to_name,
        "group_graph": ReferenceGraphIndex.build(nodes, edges),
        "known_names": known_names,
        "always_candidate_names": always_candidate_names,
        "ordered_security": _sort_rules(config.firewall.security_rules),
        "ordered_nat": _sort_rules(config.nat.rules),
    }
    cache[scope_key] = bundle
    return bundle


def _pan_candidate_names(query: str, bundle: dict[str, Any]) -> set[str] | None:
    hits = bundle["ip_index"].query_ip(query)
    if not hits and ("." not in query and ":" not in query):
        return None
    id_to_name = bundle["id_to_name"]
    matched = {id_to_name[rid] for rid in hits}
    matched.add(query)
    if matched:
        for deps in bundle["group_graph"].get_dependencies(list(matched), direction="reverse"):
            matched.update(deps)
    matched.update(bundle["always_candidate_names"])
    return matched


def evaluate_paloalto_policy_lookup(
    config: PANOSConfig,
    *,
    scope: str | None = None,
    policy_type: str = "security",
    src_zone: str = "any",
    dst_zone: str = "any",
    src_addr: str = "",
    dst_addr: str = "",
    packet_trace: bool = False,
    egress_interface: str | None = None,
    src_user: str = "any",
    dst_port: str = "",
    protocol: str = "any",
) -> dict[str, Any]:
    """Evaluate Palo Alto security or NAT rules top-to-bottom for a 5-tuple query."""
    ptype = (policy_type or "security").strip().lower()
    if ptype not in ("security", "nat"):
        raise ValueError("policy_type must be 'security' or 'nat'")

    bundle = _pan_build_lookup_bundle(config, scope)
    addr_map = bundle["addr_map"]
    group_map = bundle["group_map"]
    svc_specs = bundle["svc_specs"]
    svc_groups = bundle["svc_groups"]
    known_names = bundle["known_names"]
    sz_q = (src_zone or "any").strip().lower()
    dz_q = (dst_zone or "any").strip().lower()
    src_q = (src_addr or "").strip()
    dst_q = (dst_addr or "").strip()
    user_q = (src_user or "any").strip().lower()

    proto_clean = (protocol or "any").strip().lower()
    port_clean = (dst_port or "").strip()
    if proto_clean in ("icmp", "any") and not port_clean:
        svc_query = proto_clean
    elif port_clean and proto_clean not in ("any", ""):
        svc_query = f"{proto_clean}/{port_clean}"
    elif port_clean:
        svc_query = port_clean
    else:
        svc_query = proto_clean

    ordered_rules = bundle["ordered_security"] if ptype == "security" else bundle["ordered_nat"]
    src_candidates = (
        _pan_candidate_names(src_q, bundle)
        if src_q and src_q.lower() not in ("any", "all")
        else None
    )
    dst_candidates = (
        _pan_candidate_names(dst_q, bundle)
        if dst_q and dst_q.lower() not in ("any", "all")
        else None
    )

    unresolved_addresses = {
        name for name, rows in addr_map.items()
        if any(row.fqdn or row.ip_wildcard for row in rows)
    } if packet_trace else set()
    if packet_trace:
        unresolved_addresses.update(
            grp.name for grp in config.objects.address_groups
            if grp.name and grp.dynamic_filter and _pan_scope_matches(grp.scope, scope)
        )
    unresolved_services = {"APPLICATION-DEFAULT"}
    if packet_trace:
        unresolved_services.update(
            svc.name.upper() for svc in config.objects.services if svc.name and _pan_scope_matches(svc.scope, scope)
            and (svc.name.upper() not in svc_specs or any(
                spec.source_port for spec in (svc.tcp, svc.udp, svc.sctp) if spec
            ))
        )
    matches: list[dict[str, Any]] = []
    for idx, rule in enumerate(ordered_rules, start=1):
        if not _pan_scope_matches(rule.scope, scope):
            continue
        if (rule.disabled or "no").lower() == "yes":
            continue

        from_z = [z.strip().lower() for z in (rule.from_zones or ["any"])]
        to_z = [z.strip().lower() for z in (rule.to_zones or ["any"])]
        if sz_q not in ("", "any") and "any" not in from_z and sz_q not in from_z:
            continue
        if dz_q not in ("", "any") and "any" not in to_z and dz_q not in to_z:
            continue

        if packet_trace and ptype == "nat" and rule.to_interface not in (None, "", "any", egress_interface):
            continue
        src_unknown = packet_trace and contains_unresolved_member(rule.source, unresolved_addresses, group_map, normalize=str)
        dst_unknown = packet_trace and contains_unresolved_member(rule.destination, unresolved_addresses, group_map, normalize=str)
        if src_q and src_q.lower() not in ("any", "all") and not src_unknown:
            if (
                src_candidates is not None
                and rule.source
                and not (ptype == "security" and (rule.negate_source or "no").lower() == "yes")
                and not any(
                    ((m := (member or "").strip()) in src_candidates)
                    or (m not in known_names)
                    or (m.lower() in ("any", "all", ""))
                    for member in rule.source
                )
            ):
                continue
            src_hit = _pan_addr_matches(src_q, rule.source, addr_map, group_map)
            if ptype == "security" and (rule.negate_source or "no").lower() == "yes":
                src_hit = not src_hit
            if not src_hit:
                continue

        if dst_q and dst_q.lower() not in ("any", "all") and not dst_unknown:
            if (
                dst_candidates is not None
                and rule.destination
                and not (ptype == "security" and (rule.negate_destination or "no").lower() == "yes")
                and not any(
                    ((m := (member or "").strip()) in dst_candidates)
                    or (m not in known_names)
                    or (m.lower() in ("any", "all", ""))
                    for member in rule.destination
                )
            ):
                continue
            dst_hit = _pan_addr_matches(dst_q, rule.destination, addr_map, group_map)
            if ptype == "security" and (rule.negate_destination or "no").lower() == "yes":
                dst_hit = not dst_hit
            if not dst_hit:
                continue

        if ptype == "security":
            users = [u.strip().lower() for u in (rule.source_user or ["any"])]
            if user_q not in ("", "any") and "any" not in users and user_q not in users:
                continue
            rule_svcs = rule.service or ["any"]
        else:
            rule_svcs = [rule.service] if rule.service else ["any"]

        svc_unknown = packet_trace and contains_unresolved_member(rule_svcs, unresolved_services, svc_groups)
        if not svc_unknown and not service_tokens_match(rule_svcs, svc_query, svc_specs, svc_groups, allow_app_default=True):
            continue
        criteria_unknown = packet_trace and (
            src_unknown or dst_unknown or svc_unknown
            or (ptype == "security" and (any(
                token.lower() != "any" for tokens in (rule.application, rule.source_user, rule.category,
                    rule.source_hip, rule.destination_hip, rule.hip_profiles) for token in (tokens or [])
            ) or bool(rule.schedule or rule.target)))
            or (ptype == "nat" and rule.active_active_device_binding not in (None, "", "both"))
        )

        if ptype == "security":
            action_val = (rule.action or "allow").upper()
            record: dict[str, Any] = {
                "index": idx,
                "name": rule.name or f"Rule #{idx}",
                "scope": _scope_label(rule.scope),
                "rulebase_position": rule.rulebase_position or "local",
                "src_zone": ", ".join(rule.from_zones or []) or "any",
                "dst_zone": ", ".join(rule.to_zones or []) or "any",
                "source": ", ".join(rule.source or []) or "any",
                "destination": ", ".join(rule.destination or []) or "any",
                "application": ", ".join(rule.application or []) or "any",
                "service": ", ".join(rule_svcs) or "any",
                "action": action_val,
            }
        else:
            src_t, dst_t = _format_pan_nat_summary(rule)
            record = {
                "index": idx,
                "name": rule.name or f"NAT #{idx}",
                "scope": _scope_label(rule.scope),
                "rulebase_position": rule.rulebase_position or "local",
                "src_zone": ", ".join(rule.from_zones or []) or "any",
                "dst_zone": ", ".join(rule.to_zones or []) or "any",
                "source": ", ".join(rule.source or []) or "any",
                "destination": ", ".join(rule.destination or []) or "any",
                "service": rule.service or "any",
                "src_translation": src_t,
                "dst_translation": dst_t,
                "static_destination_address": rule.destination_translation.translated_address if rule.destination_translation is not None and rule.dynamic_destination_translation is None else None,
                "static_destination_port": rule.destination_translation.translated_port if rule.destination_translation is not None and rule.dynamic_destination_translation is None else None,
                "action": "NAT",
            }
        if criteria_unknown:
            record["action"] = "INDETERMINATE"
            record["unresolved_criteria"] = "Application, identity, address, service or rule scope criteria unresolved"
        matches.append(record)

    if matches:
        first = matches[0]
        return {
            "vendor": "palo_alto",
            "policy_type": ptype,
            "matched": True,
            "action": first["action"],
            "reason": f"Matched {ptype.upper()} rule '{first['name']}' (index {first['index']}).",
            "match": first,
            "shadowed": matches[1:],
        }

    if ptype == "security" and sz_q not in ("", "any") and sz_q == dz_q:
        default_intra = next(
            (
                r
                for r in config.firewall.default_security_rules
                if (r.name or "").lower() == "intrazone-default" and _pan_scope_matches(r.scope, scope)
            ),
            None,
        )
        intra_action = (default_intra.action if default_intra and default_intra.action else "allow").upper()
        return {
            "vendor": "palo_alto",
            "policy_type": ptype,
            "matched": False,
            "action": intra_action,
            "reason": f"No explicit rule matched; same-zone traffic hits intrazone-default ({intra_action}).",
            "match": None,
            "shadowed": [],
        }

    return {
        "vendor": "palo_alto",
        "policy_type": ptype,
        "matched": False,
        "action": "DENY",
        "reason": f"No {ptype.upper()} rule matched all criteria (Implicit Deny / interzone-default).",
        "match": None,
        "shadowed": [],
    }
