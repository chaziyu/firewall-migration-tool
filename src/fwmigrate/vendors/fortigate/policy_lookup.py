"""FortiGate 5-tuple Policy Match Simulator."""

from __future__ import annotations

from typing import Any

from fwmigrate.analysis.traffic.policy_shared import (
    WELL_KNOWN_SERVICES,
    ip_matches_literal,
    parse_port_specs,
    service_tokens_match,
)
from .model.source import FGConfig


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

    svc_specs: dict[str, list[tuple[str, int, int]]] = {k: list(v) for k, v in WELL_KNOWN_SERVICES.items()}
    for svc in config.services:
        if not _fg_vdom_matches(svc.vdom, vdom):
            continue
        specs: list[tuple[str, int, int]] = []
        specs.extend(parse_port_specs(svc.tcp_portrange, "TCP", sep_regex=r"\s+"))
        specs.extend(parse_port_specs(svc.udp_portrange, "UDP", sep_regex=r"\s+"))
        specs.extend(parse_port_specs(svc.sctp_portrange, "SCTP", sep_regex=r"\s+"))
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
        if vip.extip and ip_matches_literal(q_clean, vip.extip):
            return True
        for m_ip in vip.mappedip or []:
            if ip_matches_literal(q_clean, m_ip):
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
        if addr.subnet and ip_matches_literal(q_clean, addr.subnet):
            return True
        if addr.ip6 and ip_matches_literal(q_clean, addr.ip6):
            return True
        if addr.start_ip and addr.end_ip and ip_matches_literal(q_clean, f"{addr.start_ip}-{addr.end_ip}"):
            return True
        if addr.fqdn and q_clean.lower() == addr.fqdn.strip().lower():
            return True
        if (addr.type or "").lower() == "interface-subnet" and addr.associated_interface:
            for ip_net in iface_subnets.get(addr.associated_interface, []):
                if ip_matches_literal(q_clean, ip_net):
                    return True

    return ip_matches_literal(q_clean, name)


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

        svc_hit = service_tokens_match(pol.service or ["ALL"], proto_q, svc_specs, svc_groups)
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
