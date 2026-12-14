"""Read-only 5-tuple Policy Match Simulator for FortiGate and Palo Alto configs."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from re import compile as re_compile, split as re_split
from typing import Any

from fwmigrate.source_reporting.ip_match import parse_ipv4_range
from fwmigrate.vendors.cisco_asa.model.source import CiscoASAConfig
from fwmigrate.vendors.fortigate.model.source import FGConfig
from fwmigrate.vendors.palo_alto.model.source import PANOSConfig
from fwmigrate.vendors.palo_alto.source_model import PANScope, pan_scope_identity

# Built-in FortiGate well-known service definitions:
# SERVICE_NAME -> list of (protocol, port_start, port_end) where 0..65535 means any port.
_WELL_KNOWN_SERVICES: dict[str, list[tuple[str, int, int]]] = {
    "ALL": [("ALL", 0, 65535)],
    "ANY": [("ALL", 0, 65535)],
    "ALL_TCP": [("TCP", 1, 65535)],
    "TCP": [("TCP", 1, 65535)],
    "ALL_UDP": [("UDP", 1, 65535)],
    "UDP": [("UDP", 1, 65535)],
    "ALL_ICMP": [("ICMP", 0, 65535)],
    "ICMP": [("ICMP", 0, 65535)],
    "PING": [("ICMP", 0, 65535)],
    "HTTP": [("TCP", 80, 80)],
    "HTTPS": [("TCP", 443, 443)],
    "SSH": [("TCP", 22, 22)],
    "TELNET": [("TCP", 23, 23)],
    "DNS": [("TCP", 53, 53), ("UDP", 53, 53)],
    "RDP": [("TCP", 3389, 3389)],
    "SMTP": [("TCP", 25, 25)],
    "SMTPS": [("TCP", 465, 465)],
    "SUBMISSION": [("TCP", 587, 587)],
    "FTP": [("TCP", 21, 21)],
    "NTP": [("UDP", 123, 123)],
    "SNMP": [("UDP", 161, 161), ("UDP", 162, 162)],
    "SYSLOG": [("UDP", 514, 514)],
    "SMB": [("TCP", 445, 445)],
    "LDAP": [("TCP", 389, 389)],
    "LDAPS": [("TCP", 636, 636)],
    "DHCP": [("UDP", 67, 68)],
    "RADIUS": [("UDP", 1812, 1813)],
    "IKE": [("UDP", 500, 500), ("UDP", 4500, 4500)],
}

# PAN-OS built-in service aliases.
_PAN_BUILTIN_SERVICES: dict[str, list[tuple[str, int, int]]] = {
    "SERVICE-HTTP": [("TCP", 80, 80)],
    "SERVICE-HTTPS": [("TCP", 443, 443)],
}

_PROTO_PORT_RE = re_compile(r"^(TCP|UDP|SCTP)/(\d+)(?:-(\d+))?$")
_RULEBASE_ORDER = {"pre": 0, "local": 1, "post": 2}


def _strip_port(val: str | None) -> str:
    s = str(val or "").strip()
    if ":" in s and not s.startswith("["):
        return s.split(":", 1)[0].strip()
    return s


def _parse_query_ip(query: str) -> IPv4Address | IPv6Address | None:
    try:
        return ip_address(_strip_port(query))
    except ValueError:
        return None


def _ip_matches_literal(query: str, candidate: str | None) -> bool:
    """Match an IP query (or name query) against an IPv4/IPv6 CIDR, netmask, or range."""
    q_clean = _strip_port(query)
    c_clean = str(candidate or "").strip()
    if not c_clean:
        return False
    if q_clean.lower() == c_clean.lower():
        return True

    q_ip = _parse_query_ip(q_clean)
    if q_ip is None:
        return False

    if q_ip.version == 4:
        bounds = parse_ipv4_range(c_clean)
        if bounds is not None:
            q_int = int(q_ip)
            return bounds[0] <= q_int <= bounds[1]
        return False

    try:
        net = ip_network(c_clean, strict=False)
        return net.version == 6 and q_ip in net
    except ValueError:
        if "-" in c_clean:
            left, right = c_clean.split("-", 1)
            try:
                lo = IPv6Address(left.strip())
                hi = IPv6Address(right.strip())
                return int(min(lo, hi)) <= int(q_ip) <= int(max(lo, hi))
            except ValueError:
                return False
    return False


def _parse_port_specs(spec_str: str | None, proto: str, *, sep_regex: str = r"[\s,]+") -> list[tuple[str, int, int]]:
    """Parse FortiGate space-separated or PAN-OS comma-separated port specs into (proto, lo, hi)."""
    out: list[tuple[str, int, int]] = []
    if not spec_str:
        return out
    for token in re_split(sep_regex, spec_str.strip()):
        dst_part = token.split(":", 1)[0].strip()
        if not dst_part:
            continue
        if "-" in dst_part:
            parts = dst_part.split("-", 1)
            try:
                lo, hi = int(parts[0]), int(parts[1])
                out.append((proto, min(lo, hi), max(lo, hi)))
            except ValueError:
                continue
        else:
            try:
                p = int(dst_part)
                out.append((proto, p, p))
            except ValueError:
                continue
    return out


def _expand_service_specs(
    svc_name: str,
    svc_specs: dict[str, list[tuple[str, int, int]]],
    svc_groups: dict[str, list[str]],
    visited: set[str],
) -> list[tuple[str, int, int]]:
    key = svc_name.strip().upper()
    if not key or key in visited:
        return []
    visited.add(key)
    if key in svc_groups:
        out: list[tuple[str, int, int]] = []
        for member in svc_groups[key]:
            out.extend(_expand_service_specs(member, svc_specs, svc_groups, visited))
        return out
    return list(svc_specs.get(key, []))


def _collect_group_names(grp_name: str, groups: dict[str, list[str]], visited: set[str]) -> set[str]:
    key = grp_name.upper()
    if key in visited:
        return set()
    visited.add(key)
    names: set[str] = {key}
    for member in groups.get(key, []):
        mu = member.upper()
        names.add(mu)
        if mu in groups:
            names.update(_collect_group_names(mu, groups, visited))
    return names


def _parse_query_specs(
    query: str,
    svc_specs: dict[str, list[tuple[str, int, int]]],
    svc_groups: dict[str, list[str]],
) -> tuple[str, list[tuple[str, int, int]]]:
    q = query.strip().upper()
    if q in ("", "ANY", "ALL", "IP"):
        return q, [("ALL", 0, 65535)]

    m = _PROTO_PORT_RE.match(q)
    if m:
        proto = m.group(1)
        lo = int(m.group(2))
        hi = int(m.group(3)) if m.group(3) else lo
        return q, [(proto, min(lo, hi), max(lo, hi))]

    if q.isdigit():
        p = int(q)
        return q, [("TCP", p, p), ("UDP", p, p)]

    if q in svc_specs:
        return q, svc_specs[q]
    if q in svc_groups:
        return q, _expand_service_specs(q, svc_specs, svc_groups, set())
    return q, []


def _specs_overlap(pol_specs: list[tuple[str, int, int]], q_specs: list[tuple[str, int, int]]) -> bool:
    for p_proto, p_lo, p_hi in pol_specs:
        if p_proto == "ALL":
            return True
        for q_proto, q_lo, q_hi in q_specs:
            if q_proto == "ALL":
                return True
            if p_proto == q_proto and max(p_lo, q_lo) <= min(p_hi, q_hi):
                return True
    return False


def _service_tokens_match(
    pol_tokens: list[str],
    proto_query: str,
    svc_specs: dict[str, list[tuple[str, int, int]]],
    svc_groups: dict[str, list[str]],
    *,
    allow_app_default: bool = False,
) -> bool:
    q_upper, q_specs = _parse_query_specs(proto_query, svc_specs, svc_groups)
    if q_upper in ("", "ANY", "ALL", "IP"):
        return True

    for token in pol_tokens:
        tok_upper = token.strip().upper()
        if not tok_upper:
            continue
        if tok_upper in ("ALL", "ANY", q_upper):
            return True
        if allow_app_default and tok_upper == "APPLICATION-DEFAULT":
            return True
        if tok_upper in svc_groups:
            members = _collect_group_names(tok_upper, svc_groups, set())
            if q_upper in members or "ALL" in members or "ANY" in members:
                return True
        pol_specs = _expand_service_specs(tok_upper, svc_specs, svc_groups, set())
        if pol_specs and q_specs and _specs_overlap(pol_specs, q_specs):
            return True
        if not q_specs and q_upper in tok_upper:
            return True
    return False


# ---------------------------------------------------------------------------
# FortiGate Policy Match Simulator
# ---------------------------------------------------------------------------


def _fg_vdom_matches(item_vdom: str | None, target_vdom: str | None) -> bool:
    if not target_vdom or target_vdom.lower() == "all":
        return True
    return (item_vdom or "root").lower() == target_vdom.lower()


def _fg_build_indexes(config: FGConfig, vdom: str | None):
    addr_by_name: dict[str, list[Any]] = {}
    for addr in config.addresses:
        if _fg_vdom_matches(addr.vdom, vdom):
            addr_by_name.setdefault(addr.name, []).append(addr)

    iface_subnets: dict[str, list[str]] = {}
    for iface in config.interfaces:
        if _fg_vdom_matches(iface.vdom, vdom) and iface.ip:
            iface_subnets.setdefault(iface.name, []).append(iface.ip)

    groups: dict[str, Any] = {}
    for grp in config.address_groups:
        if _fg_vdom_matches(grp.vdom, vdom):
            groups[grp.name] = grp

    vips: dict[str, Any] = {}
    for vip in config.vips:
        if _fg_vdom_matches(vip.vdom, vdom):
            vips[vip.name] = vip

    vip_groups: dict[str, list[str]] = {}
    for vg in config.vip_groups:
        if _fg_vdom_matches(vg.vdom, vdom):
            vip_groups[vg.name] = list(vg.members or [])

    svc_specs: dict[str, list[tuple[str, int, int]]] = {k: list(v) for k, v in _WELL_KNOWN_SERVICES.items()}
    for svc in config.services:
        if not _fg_vdom_matches(svc.vdom, vdom):
            continue
        specs: list[tuple[str, int, int]] = []
        specs.extend(_parse_port_specs(svc.tcp_portrange, "TCP", sep_regex=r"\s+"))
        specs.extend(_parse_port_specs(svc.udp_portrange, "UDP", sep_regex=r"\s+"))
        specs.extend(_parse_port_specs(svc.sctp_portrange, "SCTP", sep_regex=r"\s+"))
        proto = (svc.protocol or "").upper()
        if not specs:
            if "ICMP" in proto:
                specs.append(("ICMP", 0, 65535))
            elif proto in ("ALL", "IP"):
                specs.append(("ALL", 0, 65535))
        if specs:
            svc_specs[svc.name.upper()] = specs

    svc_groups: dict[str, list[str]] = {}
    for sg in config.service_groups:
        if _fg_vdom_matches(sg.vdom, vdom):
            svc_groups[sg.name.upper()] = [m for m in (sg.members or []) if m]

    return addr_by_name, iface_subnets, groups, vips, vip_groups, svc_specs, svc_groups


def _fg_addr_matches(
    query: str,
    obj_name: str,
    addr_by_name: dict[str, list[Any]],
    iface_subnets: dict[str, list[str]],
    groups: dict[str, Any],
    vips: dict[str, Any] | None,
    vip_groups: dict[str, list[str]] | None,
    visited: set[str] | None = None,
) -> bool:
    name = (obj_name or "").strip()
    low = name.lower()
    if low in ("all", "any", ""):
        return True
    q_clean = query.strip()
    if q_clean.lower() == low:
        return True

    seen = visited if visited is not None else set()
    if name in seen:
        return False
    seen.add(name)

    if vip_groups and name in vip_groups:
        for member in vip_groups[name]:
            if _fg_addr_matches(q_clean, member, addr_by_name, iface_subnets, groups, vips, vip_groups, seen):
                return True

    if vips and name in vips:
        vip = vips[name]
        if vip.extip and _ip_matches_literal(q_clean, vip.extip):
            return True
        for m_ip in vip.mappedip or []:
            if _ip_matches_literal(q_clean, m_ip):
                return True

    if name in groups:
        grp = groups[name]
        if (grp.exclude or "").lower() == "enable":
            for ex in grp.exclude_members or []:
                if _fg_addr_matches(q_clean, ex, addr_by_name, iface_subnets, groups, vips, vip_groups, set(seen)):
                    return False
        for member in grp.members or []:
            if _fg_addr_matches(q_clean, member, addr_by_name, iface_subnets, groups, vips, vip_groups, seen):
                return True

    for addr in addr_by_name.get(name, []):
        if addr.subnet and _ip_matches_literal(q_clean, addr.subnet):
            return True
        if addr.ip6 and _ip_matches_literal(q_clean, addr.ip6):
            return True
        if addr.start_ip and addr.end_ip and _ip_matches_literal(q_clean, f"{addr.start_ip}-{addr.end_ip}"):
            return True
        if addr.fqdn and q_clean.lower() == addr.fqdn.strip().lower():
            return True
        if (addr.type or "").lower() == "interface-subnet" and addr.associated_interface:
            for ip_net in iface_subnets.get(addr.associated_interface, []):
                if _ip_matches_literal(q_clean, ip_net):
                    return True

    return _ip_matches_literal(q_clean, name)


def _fg_policy_record(pol: Any) -> dict[str, Any]:
    return {
        "id": str(pol.policy_id) if pol.policy_id is not None else "-",
        "name": pol.name or f"Policy #{pol.policy_id or '-'}",
        "vdom": pol.vdom or "root",
        "src_interface": ", ".join(pol.srcintf or []) or "any",
        "dst_interface": ", ".join(pol.dstintf or []) or "any",
        "source": ", ".join(pol.srcaddr or pol.srcaddr6 or []) or "all",
        "destination": ", ".join(pol.dstaddr or pol.dstaddr6 or []) or "all",
        "service": ", ".join(pol.service or []) or "ALL",
        "action": (pol.action or "deny").upper(),
        "nat": pol.nat or "disable",
        "schedule": pol.schedule or "always",
        "comments": pol.comments or "",
    }


def evaluate_fortigate_policy_lookup(
    config: FGConfig,
    *,
    vdom: str | None = None,
    src_iface: str = "any",
    dst_iface: str = "any",
    src_addr: str = "",
    dst_addr: str = "",
    protocol: str = "any",
) -> dict[str, Any]:
    """Evaluate FortiGate firewall policies top-to-bottom for a 5-tuple query."""
    addr_by_name, iface_subnets, groups, vips, vip_groups, svc_specs, svc_groups = _fg_build_indexes(config, vdom)

    src_i_q = (src_iface or "any").strip().lower()
    dst_i_q = (dst_iface or "any").strip().lower()
    src_q = (src_addr or "").strip()
    dst_q = (dst_addr or "").strip()
    proto_q = (protocol or "any").strip()

    matches: list[dict[str, Any]] = []
    for pol in config.policies:
        if not _fg_vdom_matches(pol.vdom, vdom):
            continue
        if (pol.status or "enable").lower() == "disable":
            continue

        pol_src_intfs = [x.strip().lower() for x in (pol.srcintf or ["any"])]
        if src_i_q not in ("", "any") and "any" not in pol_src_intfs and src_i_q not in pol_src_intfs:
            continue

        pol_dst_intfs = [x.strip().lower() for x in (pol.dstintf or ["any"])]
        if dst_i_q not in ("", "any") and "any" not in pol_dst_intfs and dst_i_q not in pol_dst_intfs:
            continue

        if src_q and src_q.lower() not in ("any", "all"):
            src_names = pol.srcaddr or pol.srcaddr6 or ["all"]
            src_hit = any(
                _fg_addr_matches(src_q, n, addr_by_name, iface_subnets, groups, None, None)
                for n in src_names
            )
            if (pol.srcaddr_negate or "").lower() == "enable":
                src_hit = not src_hit
            if not src_hit:
                continue

        if dst_q and dst_q.lower() not in ("any", "all"):
            dst_names = pol.dstaddr or pol.dstaddr6 or ["all"]
            dst_hit = any(
                _fg_addr_matches(dst_q, n, addr_by_name, iface_subnets, groups, vips, vip_groups)
                for n in dst_names
            )
            if (pol.dstaddr_negate or "").lower() == "enable":
                dst_hit = not dst_hit
            if not dst_hit:
                continue

        svc_hit = _service_tokens_match(pol.service or ["ALL"], proto_q, svc_specs, svc_groups)
        if (pol.service_negate or "").lower() == "enable" and proto_q.lower() not in ("", "any", "all", "ip"):
            svc_hit = not svc_hit
        if not svc_hit:
            continue

        matches.append(_fg_policy_record(pol))

    if not matches:
        return {
            "vendor": "fortigate",
            "matched": False,
            "action": "DENY",
            "reason": "No enabled FortiGate policy matched all criteria (Implicit DENY).",
            "match": None,
            "shadowed": [],
        }

    first = matches[0]
    return {
        "vendor": "fortigate",
        "matched": True,
        "action": first["action"],
        "reason": f"Matched Policy #{first['id']} ({first['name']}) — {first['action']}.",
        "match": first,
        "shadowed": matches[1:],
    }


# ---------------------------------------------------------------------------
# Palo Alto Policy Match Simulator
# ---------------------------------------------------------------------------


def _scope_label(scope: PANScope | None) -> str:
    if scope is None:
        return "shared"
    return scope.vsys or scope.device_group or scope.name or pan_scope_identity(scope)


def _pan_scope_matches(item_scope: PANScope | None, target_scope: str | None) -> bool:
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
    for addr in config.addresses:
        if addr.name and _pan_scope_matches(addr.scope, scope):
            addr_map.setdefault(addr.name, []).append(addr)

    group_map: dict[str, list[str]] = {}
    for grp in config.address_groups:
        if grp.name and _pan_scope_matches(grp.scope, scope):
            group_map[grp.name] = [m for m in (grp.static_members or []) if m]

    svc_specs: dict[str, list[tuple[str, int, int]]] = {k: list(v) for k, v in _PAN_BUILTIN_SERVICES.items()}
    for svc in config.services:
        if not svc.name or not _pan_scope_matches(svc.scope, scope):
            continue
        specs: list[tuple[str, int, int]] = []
        if svc.tcp and svc.tcp.port:
            specs.extend(_parse_port_specs(svc.tcp.port, "TCP", sep_regex=r"[\s,]+"))
        if svc.udp and svc.udp.port:
            specs.extend(_parse_port_specs(svc.udp.port, "UDP", sep_regex=r"[\s,]+"))
        if svc.sctp and svc.sctp.port:
            specs.extend(_parse_port_specs(svc.sctp.port, "SCTP", sep_regex=r"[\s,]+"))
        if specs:
            svc_specs[svc.name.upper()] = specs

    svc_groups: dict[str, list[str]] = {}
    for sg in config.service_groups:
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
            if obj.ip_netmask and _ip_matches_literal(q_clean, obj.ip_netmask):
                return True
            if obj.ip_range and _ip_matches_literal(q_clean, obj.ip_range):
                return True
            if obj.fqdn and q_clean.lower() in obj.fqdn.strip().lower():
                return True
        if _ip_matches_literal(q_clean, name):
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


def evaluate_paloalto_policy_lookup(
    config: PANOSConfig,
    *,
    scope: str | None = None,
    policy_type: str = "security",
    src_zone: str = "any",
    dst_zone: str = "any",
    src_addr: str = "",
    dst_addr: str = "",
    src_user: str = "any",
    dst_port: str = "",
    protocol: str = "any",
) -> dict[str, Any]:
    """Evaluate Palo Alto security or NAT rules top-to-bottom for a 5-tuple query."""
    ptype = (policy_type or "security").strip().lower()
    if ptype not in ("security", "nat"):
        raise ValueError("policy_type must be 'security' or 'nat'")

    addr_map, group_map, svc_specs, svc_groups = _pan_build_indexes(config, scope)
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

    raw_rules = list(config.security_rules if ptype == "security" else config.nat_rules)
    ordered_rules = sorted(
        raw_rules,
        key=lambda r: (
            _RULEBASE_ORDER.get(r.rulebase_position or "local", 1),
            r.source_order if r.source_order is not None else 0,
        ),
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

        if src_q and src_q.lower() not in ("any", "all"):
            src_hit = _pan_addr_matches(src_q, rule.source, addr_map, group_map)
            if ptype == "security" and (rule.negate_source or "no").lower() == "yes":
                src_hit = not src_hit
            if not src_hit:
                continue

        if dst_q and dst_q.lower() not in ("any", "all"):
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

        if not _service_tokens_match(rule_svcs, svc_query, svc_specs, svc_groups, allow_app_default=True):
            continue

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
                "action": "NAT",
            }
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
            (r for r in config.default_security_rules if (r.name or "").lower() == "intrazone-default" and _pan_scope_matches(r.scope, scope)),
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


_ASA_PORT_NAMES: dict[str, int] = {
    "echo": 7,
    "discard": 9,
    "daytime": 13,
    "chargen": 19,
    "ftp-data": 20,
    "ftp": 21,
    "ssh": 22,
    "telnet": 23,
    "smtp": 25,
    "time": 37,
    "tacacs": 49,
    "domain": 53,
    "bootps": 67,
    "bootpc": 68,
    "tftp": 69,
    "gopher": 70,
    "finger": 79,
    "www": 80,
    "http": 80,
    "kerberos": 88,
    "pop2": 109,
    "pop3": 110,
    "sunrpc": 111,
    "ident": 113,
    "nntp": 119,
    "ntp": 123,
    "netbios-ns": 137,
    "netbios-dgm": 138,
    "netbios-ssn": 139,
    "imap4": 143,
    "snmp": 161,
    "snmptrap": 162,
    "bgp": 179,
    "irc": 194,
    "ldap": 389,
    "https": 443,
    "isakmp": 500,
    "syslog": 514,
    "ldaps": 636,
    "rtsp": 554,
    "citrix-ica": 1494,
    "sqlnet": 1521,
    "radius": 1645,
    "radius-acct": 1646,
    "l2tp": 1701,
    "h323": 1720,
    "pptp": 1723,
    "sip": 5060,
    "aol": 5190,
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
            expanded = _expand_service_specs(str(target_name), svc_specs, svc_groups, set())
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
    q = _strip_port(query).strip()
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
        q_ip = _parse_query_ip(q_resolved)
        if etype == "any4" and q_ip is not None and q_ip.version != 4:
            return False
        if etype == "any6" and q_ip is not None and q_ip.version != 6:
            return False
        return True
    if q.lower() == str(getattr(endpoint, "value", "") or "").strip().lower():
        return True
    return any(_ip_matches_literal(q_resolved, cand) for cand in vals)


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

    # Build lookup tables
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

    # Service specs and groups
    svc_specs: dict[str, list[tuple[str, int, int]]] = dict(_WELL_KNOWN_SERVICES)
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

    # Map ACL bindings
    bindings_by_acl: dict[tuple[str, str], list[Any]] = {}
    all_bindings = [b for b in (getattr(config, "acl_bindings", ()) or ()) if not b.control_plane]
    for b in all_bindings:
        bindings_by_acl.setdefault((_asa_ctx_key(b.source_context), b.acl_name.lower()), []).append(b)

    has_any_bindings = bool(all_bindings)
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

        # Protocol & port check
        r_proto = (rule.protocol_object or rule.protocol or "ip").strip().upper()
        if r_proto == "IP":
            r_proto = "ALL"
        q_upper, q_specs = _parse_query_specs(svc_query, svc_specs, svc_groups)
        if q_upper not in ("", "ANY", "ALL", "IP"):
            if rule.destination_port is not None:
                pol_specs = _asa_port_spec_to_tuples(r_proto, rule.destination_port, svc_specs, svc_groups)
                if not _specs_overlap(pol_specs, q_specs):
                    continue
            elif rule.protocol_object:
                if not _service_tokens_match([rule.protocol_object], svc_query, svc_specs, svc_groups):
                    continue
            elif rule.service:
                if not _service_tokens_match([rule.service], svc_query, svc_specs, svc_groups):
                    continue
            else:
                if r_proto != "ALL":
                    pol_specs = [(r_proto, 0, 65535)]
                    if not _specs_overlap(pol_specs, q_specs):
                        continue

        raw_action = (rule.action or "permit").strip().lower()
        norm_action = "ALLOW" if raw_action == "permit" else "DENY"
        src_disp = getattr(rule.source_endpoint, "raw", None) or getattr(rule.source_endpoint, "value", None) or "any"
        dst_disp = getattr(rule.destination_endpoint, "raw", None) or getattr(rule.destination_endpoint, "value", None) or "any"
        svc_disp = rule.protocol_object or rule.protocol or "ip"
        if rule.destination_port and getattr(rule.destination_port, "raw", None):
            svc_disp = f"{svc_disp} {rule.destination_port.raw}"

        matches.append({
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
        })

    if matches:
        first = matches[0]
        return {
            "vendor": "cisco_asa",
            "matched": True,
            "action": first["action"],
            "reason": f"Matched ACL '{first['acl_name']}' ({first['binding']}) — {first['action']}.",
            "match": first,
            "shadowed": matches[1:],
        }

    # Check if an inbound ACL is bound on src_iface (or global) -> implicit deny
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
