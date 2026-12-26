"""Cisco ASA 5-tuple ACL and security-level Policy Match Simulator."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.traffic.policy_shared import (
    WELL_KNOWN_SERVICES,
    expand_service_specs,
    ip_matches_literal,
    parse_query_ip,
    parse_query_specs,
    service_tokens_match,
    specs_overlap,
    strip_port,
)
from .model.source import CiscoASAConfig

_ASA_PORT_NAMES: dict[str, int] = {
    "echo": 7, "discard": 9, "daytime": 13, "chargen": 19, "ftp-data": 20, "ftp": 21,
    "ssh": 22, "telnet": 23, "smtp": 25, "time": 37, "tacacs": 49, "domain": 53,
    "bootps": 67, "bootpc": 68, "tftp": 69, "gopher": 70, "finger": 79, "www": 80,
    "http": 80, "kerberos": 88, "pop2": 109, "pop3": 110, "sunrpc": 111, "ident": 113,
    "nntp": 119, "ntp": 123, "netbios-ns": 137, "netbios-dgm": 138, "netbios-ssn": 139,
    "imap4": 143, "snmp": 161, "snmptrap": 162, "bgp": 179, "irc": 194, "ldap": 389,
    "https": 443, "isakmp": 500, "syslog": 514, "ldaps": 636, "rtsp": 554,
    "citrix-ica": 1494, "sqlnet": 1521, "radius": 1645, "radius-acct": 1646,
    "l2tp": 1701, "h323": 1720, "pptp": 1723, "sip": 5060, "aol": 5190,
}


def _asa_port_num(token: str | None) -> int | None:
    s = str(token or "").strip().lower()
    if not s:
        return None
    if s.isdigit():
        return int(s)
    return _ASA_PORT_NAMES.get(s)


def _asa_port_spec_to_tuples(
    proto: str,
    spec: Any,
    svc_specs: dict[str, list[tuple[str, int, int]]] | None = None,
    svc_groups: dict[str, list[str]] | None = None,
) -> list[tuple[str, int, int]]:
    if spec is None:
        return [(proto, 1, 65535)] if proto in {"TCP", "UDP", "SCTP"} else [(proto, 0, 65535)]
    op = str(getattr(spec, "operator", "") or "").strip().lower()
    obj_name = getattr(spec, "object_name", None)
    if (op in {"object-group", "object"} or obj_name) and svc_specs is not None and svc_groups is not None:
        target_name = obj_name or (spec.values[0] if getattr(spec, "values", None) else None)
        if target_name:
            expanded = expand_service_specs(str(target_name), svc_specs, svc_groups, set())
            if expanded:
                return expanded
    vals = list(getattr(spec, "values", ()) or ())
    nums = [n for n in (_asa_port_num(v) for v in vals) if n is not None]
    if not nums:
        return [(proto, 1, 65535)] if proto in {"TCP", "UDP", "SCTP"} else [(proto, 0, 65535)]
    if op == "eq":
        return [(proto, n, n) for n in nums]
    if op == "range" and len(nums) >= 2:
        return [(proto, min(nums[0], nums[1]), max(nums[0], nums[1]))]
    if op == "gt":
        return [(proto, min(65535, nums[0] + 1), 65535)]
    if op == "lt":
        return [(proto, 0, max(0, nums[0] - 1))]
    if op == "neq":
        p = nums[0]
        out: list[tuple[str, int, int]] = []
        if p > 1:
            out.append((proto, 1, p - 1))
        if p < 65535:
            out.append((proto, p + 1, 65535))
        return out
    return [(proto, n, n) for n in nums]


def _asa_ctx_key(ctx: str | None) -> str:
    return (ctx or "global").strip().lower()


def _asa_resolve_addr_values(
    endpoint: Any,
    ctx_key: str,
    *,
    name_aliases: dict[tuple[str, str], str],
    net_objs: dict[tuple[str, str], Any],
    net_groups: dict[tuple[str, str], Any],
    iface_ips: dict[tuple[str, str], str],
    visited: set[str] | None = None,
) -> tuple[bool, list[str]]:
    """Return (is_any, list_of_ip_or_cidr_or_range_or_name)."""
    if endpoint is None:
        return True, []
    etype = str(getattr(endpoint, "type", "") or "").strip().lower()
    val = str(getattr(endpoint, "value", "") or "").strip()
    if etype in {"any", "any4", "any6"}:
        return True, [etype]
    if not val:
        return False, []
    if etype == "interface":
        ip_val = iface_ips.get((ctx_key, val.lower())) or iface_ips.get(("global", val.lower()))
        return False, [ip_val] if ip_val else [val]
    if etype in {"host", "subnet", "network", "range", "fqdn"}:
        resolved = name_aliases.get((ctx_key, val.lower())) or name_aliases.get(("global", val.lower()))
        return False, [resolved or val]
    if etype in {"object", "object-group"}:
        seen = set() if visited is None else visited
        key = f"{ctx_key}:{val.lower()}"
        if key in seen:
            return False, []
        seen.add(key)

        obj = net_objs.get((ctx_key, val.lower())) or net_objs.get(("global", val.lower()))
        if obj is not None:
            oval = str(getattr(obj, "value", "") or "").strip()
            resolved = name_aliases.get((ctx_key, oval.lower())) or name_aliases.get(("global", oval.lower()))
            return False, [resolved or oval] if oval else [val]

        grp = net_groups.get((ctx_key, val.lower())) or net_groups.get(("global", val.lower()))
        if grp is not None:
            out: list[str] = []
            entries = getattr(grp, "member_entries", None) or []
            if entries:
                for entry in entries:
                    is_any, sub_vals = _asa_resolve_addr_values(
                        entry,
                        ctx_key,
                        name_aliases=name_aliases,
                        net_objs=net_objs,
                        net_groups=net_groups,
                        iface_ips=iface_ips,
                        visited=seen,
                    )
                    if is_any:
                        return True, sub_vals
                    out.extend(sub_vals)
            else:
                for m in getattr(grp, "members", ()) or ():
                    m_str = str(m).strip()
                    if not m_str:
                        continue
                    resolved = name_aliases.get((ctx_key, m_str.lower())) or name_aliases.get(("global", m_str.lower()))
                    if resolved:
                        out.append(resolved)
                    elif (ctx_key, m_str.lower()) in net_objs or (ctx_key, m_str.lower()) in net_groups:
                        fake_ep = type("_EP", (), {"type": "object-group", "value": m_str})()
                        is_any, sub_vals = _asa_resolve_addr_values(
                            fake_ep,
                            ctx_key,
                            name_aliases=name_aliases,
                            net_objs=net_objs,
                            net_groups=net_groups,
                            iface_ips=iface_ips,
                            visited=seen,
                        )
                        if is_any:
                            return True, sub_vals
                        out.extend(sub_vals)
                    else:
                        out.append(m_str)
            return False, out
        return False, [val]
    return False, [val]


def _asa_endpoint_matches(
    query: str,
    endpoint: Any,
    ctx_key: str,
    *,
    name_aliases: dict[tuple[str, str], str],
    net_objs: dict[tuple[str, str], Any],
    net_groups: dict[tuple[str, str], Any],
    iface_ips: dict[tuple[str, str], str],
) -> bool:
    q = strip_port(query).strip()
    if q.lower() in ("", "any", "any4", "any6"):
        return True
    q_resolved = name_aliases.get((ctx_key, q.lower())) or name_aliases.get(("global", q.lower())) or q
    is_any, vals = _asa_resolve_addr_values(
        endpoint,
        ctx_key,
        name_aliases=name_aliases,
        net_objs=net_objs,
        net_groups=net_groups,
        iface_ips=iface_ips,
    )
    if is_any:
        etype = str(getattr(endpoint, "type", "") or "").strip().lower()
        q_ip = parse_query_ip(q_resolved)
        if etype == "any4" and q_ip is not None and q_ip.version != 4:
            return False
        if etype == "any6" and q_ip is not None and q_ip.version != 6:
            return False
        return True
    if q.lower() == str(getattr(endpoint, "value", "") or "").strip().lower():
        return True
    return any(ip_matches_literal(q_resolved, cand) for cand in vals)


def evaluate_cisco_asa_policy_lookup(
    config: CiscoASAConfig,
    *,
    context: str | None = None,
    src_iface: str = "any",
    dst_iface: str = "any",
    src_addr: str = "",
    dst_addr: str = "",
    dst_port: str = "",
    protocol: str = "any",
    packet_trace: bool = False,
    direction: str | None = None,
) -> dict[str, Any]:
    """Evaluate Cisco ASA ACL rules (and security-level default) for a 5-tuple query."""
    ctx_filter = (context or "").strip()
    si_q = (src_iface or "any").strip().lower()
    di_q = (dst_iface or "any").strip().lower()
    dir_filter = (direction or "").strip().lower()

    proto_clean = (protocol or "any").strip()
    port_clean = (dst_port or "").strip()
    if port_clean and proto_clean.lower() in ("tcp", "udp", "sctp") and "/" not in proto_clean:
        svc_query = f"{proto_clean}/{port_clean}"
    elif port_clean and proto_clean.lower() in ("", "any", "ip"):
        svc_query = port_clean
    else:
        svc_query = proto_clean

    name_aliases: dict[tuple[str, str], str] = {}
    for alias in getattr(config, "name_aliases", ()) or ():
        if alias.name and alias.ip_address:
            name_aliases[(_asa_ctx_key(alias.source_context), alias.name.lower())] = alias.ip_address

    net_objs: dict[tuple[str, str], Any] = {}
    for obj in getattr(config, "network_objects", ()) or ():
        net_objs[(_asa_ctx_key(obj.source_context), obj.name.lower())] = obj

    net_groups: dict[tuple[str, str], Any] = {}
    for grp in getattr(config, "network_groups", ()) or ():
        net_groups[(_asa_ctx_key(grp.source_context), grp.name.lower())] = grp

    iface_ips: dict[tuple[str, str], str] = {}
    iface_sec_levels: dict[tuple[str, str], int | None] = {}
    for iface in getattr(config, "interfaces", ()) or ():
        ck = _asa_ctx_key(iface.source_context)
        if iface.name:
            if iface.ip:
                iface_ips[(ck, iface.name.lower())] = iface.ip
            iface_sec_levels[(ck, iface.name.lower())] = iface.security_level
        if iface.nameif:
            if iface.ip:
                iface_ips[(ck, iface.nameif.lower())] = iface.ip
            iface_sec_levels[(ck, iface.nameif.lower())] = iface.security_level

    svc_specs: dict[str, list[tuple[str, int, int]]] = dict(WELL_KNOWN_SERVICES)
    for name, pnum in _ASA_PORT_NAMES.items():
        svc_specs.setdefault(name.upper(), [("TCP", pnum, pnum), ("UDP", pnum, pnum)])

    for sobj in getattr(config, "service_objects", ()) or ():
        specs: list[tuple[str, int, int]] = []
        for sp in getattr(sobj, "ports", ()) or ():
            p_upper = (sp.protocol or "IP").strip().upper()
            if p_upper == "IP":
                p_upper = "ALL"
            specs.extend(_asa_port_spec_to_tuples(p_upper, sp.destination))
        if specs:
            svc_specs[sobj.name.upper()] = specs

    svc_groups: dict[str, list[str]] = {}
    for sgrp in getattr(config, "service_groups", ()) or ():
        grp_proto = (sgrp.protocol or "IP").strip().upper()
        if grp_proto == "IP":
            grp_proto = "ALL"
        inline_specs: list[tuple[str, int, int]] = []
        members: list[str] = []
        for entry in getattr(sgrp, "member_entries", ()) or ():
            if entry.type == "group-object" and entry.value:
                members.append(entry.value)
            elif entry.type == "service-object":
                ep = (entry.protocol or grp_proto or "ALL").upper()
                if ep == "IP":
                    ep = "ALL"
                inline_specs.extend(_asa_port_spec_to_tuples(ep, entry.destination))
            elif entry.destination is not None:
                inline_specs.extend(_asa_port_spec_to_tuples(grp_proto, entry.destination))
            elif entry.value:
                members.append(entry.value)
        for sp in getattr(sgrp, "service_objects", ()) or ():
            ep = (sp.protocol or grp_proto or "ALL").upper()
            if ep == "IP":
                ep = "ALL"
            inline_specs.extend(_asa_port_spec_to_tuples(ep, sp.destination))
        if inline_specs and not members:
            svc_specs[sgrp.name.upper()] = inline_specs
        elif members:
            if inline_specs:
                synth = f"__ASA_INLINE_{sgrp.name.upper()}"
                svc_specs[synth] = inline_specs
                members.append(synth)
            svc_groups[sgrp.name.upper()] = members

    for pgrp in getattr(config, "protocol_groups", ()) or ():
        svc_groups[pgrp.name.upper()] = [str(m) for m in (getattr(pgrp, "members", ()) or ()) if m]

    bindings_by_acl: dict[tuple[str, str], list[Any]] = {}
    all_bindings = [b for b in (getattr(config, "acl_bindings", ()) or ()) if not b.control_plane]
    for b in all_bindings:
        bindings_by_acl.setdefault((_asa_ctx_key(b.source_context), b.acl_name.lower()), []).append(b)

    has_any_bindings = bool(all_bindings) or packet_trace
    applicable_outbound = any(
        (b.direction or "").lower() == "out" and (b.interface or "").lower() == di_q
        and (not ctx_filter or ctx_filter.lower() == "all" or _asa_ctx_key(b.source_context) == ctx_filter.lower())
        for b in all_bindings
    )
    if packet_trace and dir_filter == "out" and not applicable_outbound:
        return {"vendor": "cisco_asa", "matched": False, "action": "ALLOW",
                "reason": "No outbound ACL bound to egress interface.", "match": None, "shadowed": []}
    matches: list[dict[str, Any]] = []

    for idx, rule in enumerate(getattr(config, "access_rules", ()) or (), start=1):
        if getattr(rule, "inactive", False):
            continue
        ck = _asa_ctx_key(rule.source_context)
        if ctx_filter and ctx_filter.lower() != "all" and ck != ctx_filter.lower():
            continue

        rule_bindings = bindings_by_acl.get((ck, rule.acl_name.lower()), [])
        matched_binding_labels: list[str] = []
        if has_any_bindings:
            if not rule_bindings:
                continue
            for b in rule_bindings:
                b_dir = (b.direction or "global").strip().lower()
                b_iface = (b.interface or "global").strip().lower()
                if dir_filter and b_dir != "global" and b_dir != dir_filter:
                    continue
                if b_dir == "global":
                    if not packet_trace or dir_filter != "out":
                        matched_binding_labels.append("global")
                elif b_dir == "in" and (si_q in ("", "any") or b_iface == si_q):
                    if not dir_filter or dir_filter == "in":
                        matched_binding_labels.append(f"{b.interface} (in)")
                elif b_dir == "out" and (di_q in ("", "any") or b_iface == di_q):
                    if not dir_filter or dir_filter == "out":
                        matched_binding_labels.append(f"{b.interface} (out)")
            if not matched_binding_labels:
                continue
        else:
            matched_binding_labels.append("unbound")

        if not _asa_endpoint_matches(
            src_addr,
            rule.source_endpoint,
            ck,
            name_aliases=name_aliases,
            net_objs=net_objs,
            net_groups=net_groups,
            iface_ips=iface_ips,
        ):
            continue
        if not _asa_endpoint_matches(
            dst_addr,
            rule.destination_endpoint,
            ck,
            name_aliases=name_aliases,
            net_objs=net_objs,
            net_groups=net_groups,
            iface_ips=iface_ips,
        ):
            continue

        r_proto = (rule.protocol_object or rule.protocol or "ip").strip().upper()
        if r_proto == "IP":
            r_proto = "ALL"
        q_upper, q_specs = parse_query_specs(svc_query, svc_specs, svc_groups)
        if q_upper not in ("", "ANY", "ALL", "IP"):
            if rule.destination_port is not None:
                pol_specs = _asa_port_spec_to_tuples(r_proto, rule.destination_port, svc_specs, svc_groups)
                if not specs_overlap(pol_specs, q_specs):
                    continue
            elif rule.protocol_object:
                if not service_tokens_match([rule.protocol_object], svc_query, svc_specs, svc_groups):
                    continue
            elif rule.service:
                if not service_tokens_match([rule.service], svc_query, svc_specs, svc_groups):
                    continue
            else:
                if r_proto != "ALL":
                    pol_specs = [(r_proto, 0, 65535)]
                    if not specs_overlap(pol_specs, q_specs):
                        continue

        raw_action = (rule.action or "permit").strip().lower()
        norm_action = "ALLOW" if raw_action == "permit" else "DENY"
        if packet_trace and (rule.source_port is not None or rule.time_range or rule.user or rule.user_group
                             or rule.security_group or rule.source_security_group_value or rule.destination_security_group_value
                             or rule.icmp_type or rule.icmp_code is not None or rule.icmp_object_group):
            norm_action = "INDETERMINATE"
        src_disp = getattr(rule.source_endpoint, "raw", None) or getattr(rule.source_endpoint, "value", None) or "any"
        dst_disp = (
            getattr(rule.destination_endpoint, "raw", None)
            or getattr(rule.destination_endpoint, "value", None)
            or "any"
        )
        svc_disp = rule.protocol_object or rule.protocol or "ip"
        if rule.destination_port and getattr(rule.destination_port, "raw", None):
            svc_disp = f"{svc_disp} {rule.destination_port.raw}"

        matches.append(
            {
                "index": idx,
                "name": f"{rule.acl_name} #{rule.source_sequence or idx}",
                "acl_name": rule.acl_name,
                "context": rule.source_context or "global",
                "binding": ", ".join(dict.fromkeys(matched_binding_labels)),
                "source": src_disp,
                "destination": dst_disp,
                "service": svc_disp,
                "time_range": rule.time_range or "-",
                "action": norm_action,
            }
        )

    if matches:
        if packet_trace and dir_filter == "in":
            matches.sort(key=lambda row: row["binding"] == "global")
        first = matches[0]
        return {
            "vendor": "cisco_asa",
            "matched": True,
            "action": first["action"],
            "reason": f"Matched ACL '{first['acl_name']}' ({first['binding']}) — {first['action']}.",
            "match": first,
            "shadowed": matches[1:],
        }

    if packet_trace and dir_filter == "out":
        return {"vendor": "cisco_asa", "matched": False, "action": "DENY",
                "reason": "Applied outbound ACL has no matching ACE (implicit deny).", "match": None, "shadowed": []}

    ctx_key_for_sec = ctx_filter.lower() if ctx_filter and ctx_filter.lower() != "all" else "global"
    has_inbound_acl = any(
        (b.direction or "").lower() == "global"
        or ((b.direction or "").lower() == "in" and si_q not in ("", "any") and (b.interface or "").lower() == si_q)
        for b in all_bindings
        if not ctx_filter or ctx_filter.lower() == "all" or _asa_ctx_key(b.source_context) == ctx_key_for_sec
    )
    if not has_inbound_acl and si_q not in ("", "any") and di_q not in ("", "any"):
        s_lvl = iface_sec_levels.get((ctx_key_for_sec, si_q))
        d_lvl = iface_sec_levels.get((ctx_key_for_sec, di_q))
        if s_lvl is not None and d_lvl is not None:
            sys_settings = getattr(config, "system_settings", None)
            same_inter = bool(getattr(sys_settings, "same_security_inter", False))
            same_intra = bool(getattr(sys_settings, "same_security_intra", False))
            if s_lvl > d_lvl:
                return {
                    "vendor": "cisco_asa",
                    "matched": False,
                    "action": "ALLOW",
                    "reason": f"No inbound ACL on '{src_iface}'; higher security-level ({s_lvl}) → lower ({d_lvl}) is permitted by default.",
                    "match": None,
                    "shadowed": [],
                }
            if s_lvl == d_lvl and ((si_q == di_q and same_intra) or (si_q != di_q and same_inter)):
                return {
                    "vendor": "cisco_asa",
                    "matched": False,
                    "action": "ALLOW",
                    "reason": f"No inbound ACL on '{src_iface}'; same security-level ({s_lvl}) permitted by same-security-traffic.",
                    "match": None,
                    "shadowed": [],
                }
            return {
                "vendor": "cisco_asa",
                "matched": False,
                "action": "DENY",
                "reason": f"No inbound ACL on '{src_iface}'; security-level {s_lvl} → {d_lvl} is denied by default.",
                "match": None,
                "shadowed": [],
            }

    return {
        "vendor": "cisco_asa",
        "matched": False,
        "action": "DENY",
        "reason": "No ACL rule matched all criteria (Implicit deny ip any any).",
        "match": None,
        "shadowed": [],
    }
