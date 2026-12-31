"""FortiGate 5-tuple Policy Match Simulator."""

from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
from threading import RLock
from typing import Any

from fwmigrate.vendors.fortigate.model.address_families import (
    ipv4_vip_groups,
    ipv4_vips,
)
from fwmigrate.analysis.objects.ip_index import IPIntervalIndex
from fwmigrate.analysis.objects.reference_graph import ReferenceGraphIndex
from fwmigrate.analysis.traffic.policy_shared import (
    WELL_KNOWN_SERVICES,
    contains_unresolved_member,
    ip_matches_literal,
    parse_port_specs,
    service_tokens_match,
)
from .model.config import FortiGateConfig
from .relationships.references.scope import owned_vdom


def _fg_vdom_matches(item_vdom: str | None, target_vdom: str | None) -> bool:
    return item_vdom is not None and target_vdom is not None and item_vdom == target_vdom


def _fg_build_indexes(config: FortiGateConfig, vdom: str | None):
    addr_by_name: dict[str, list[Any]] = {}
    for addr in config.objects.addresses:
        if _fg_vdom_matches(owned_vdom(addr), vdom):
            addr_by_name.setdefault(addr.name, []).append(addr)

    iface_subnets: dict[str, list[str]] = {}
    for iface in config.network.interfaces:
        if _fg_vdom_matches(owned_vdom(iface), vdom) and iface.ip:
            iface_subnets.setdefault(iface.name, []).append(iface.ip)

    groups: dict[str, Any] = {}
    for grp in config.objects.address_groups:
        if _fg_vdom_matches(owned_vdom(grp), vdom):
            groups[grp.name] = grp

    vips: dict[str, Any] = {}
    for vip in ipv4_vips(config):
        if _fg_vdom_matches(owned_vdom(vip), vdom):
            vips[vip.name] = vip

    vip_groups: dict[str, list[str]] = {}
    for vg in ipv4_vip_groups(config):
        if _fg_vdom_matches(owned_vdom(vg), vdom):
            vip_groups[vg.name] = list(vg.members or [])

    svc_specs: dict[str, list[tuple[str, int, int]]] = {k: list(v) for k, v in WELL_KNOWN_SERVICES.items()}
    for svc in config.objects.services:
        if not _fg_vdom_matches(owned_vdom(svc), vdom):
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
    for sg in config.objects.service_groups:
        if _fg_vdom_matches(owned_vdom(sg), vdom):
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
    trace_vips: tuple[str, ...] | None = None,
) -> bool:
    name = (obj_name or "").strip()
    low = name.lower()
    if low in ("all", "any", ""):
        return True
    q_clean = query.strip()
    # Packet simulation requires actual DNAT identity, unlike object-search lookup.
    if trace_vips is not None and vips and name in vips:
        return name in trace_vips
    if q_clean.lower() == low:
        return True

    seen = visited if visited is not None else set()
    if name in seen:
        return False
    seen.add(name)

    if vip_groups and name in vip_groups:
        for member in vip_groups[name]:
            if _fg_addr_matches(q_clean, member, addr_by_name, iface_subnets, groups, vips, vip_groups, seen, trace_vips):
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
                if _fg_addr_matches(q_clean, ex, addr_by_name, iface_subnets, groups, vips, vip_groups, set(seen), trace_vips):
                    return False
        for member in grp.members or []:
            if _fg_addr_matches(q_clean, member, addr_by_name, iface_subnets, groups, vips, vip_groups, seen, trace_vips):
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
        "vdom": owned_vdom(pol),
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


class PolicyLookupCache:
    """Bound lookup indexes to the lifetime of one analyzed configuration."""

    def __init__(self, config):
        self.config = config
        self._bundles = OrderedDict()
        self._lock = RLock()

    def get(self, config, vdom):
        if config is not self.config:
            raise ValueError("Policy lookup cache belongs to a different configuration")
        key = (vdom or "").strip().lower()
        with self._lock:
            if key not in self._bundles:
                self._bundles[key] = _fg_build_lookup_bundle(config, vdom)
                if len(self._bundles) > 8:
                    self._bundles.popitem(last=False)
            self._bundles.move_to_end(key)
            return self._bundles[key]

    def __deepcopy__(self, memo):
        return type(self)(deepcopy(self.config, memo))


def _fg_build_lookup_bundle(config: FortiGateConfig, vdom: str | None) -> dict[str, Any]:
    vdom_key = (vdom or "").strip().lower()

    addr_by_name, iface_subnets, groups, vips, vip_groups, svc_specs, svc_groups = _fg_build_indexes(config, vdom)

    src_records: list[tuple[int, str]] = []
    src_names: list[str] = []
    known_names: set[str] = set()
    always_candidate_names: set[str] = {"all", "any", ""}

    def _add_src_record(name: str, text: str | None) -> None:
        if not text:
            return
        rid = len(src_names)
        src_names.append(name)
        src_records.append((rid, text))

    for name, addrs in addr_by_name.items():
        known_names.add(name)
        for addr in addrs:
            if addr.subnet:
                _add_src_record(name, addr.subnet)
            if addr.ip6:
                _add_src_record(name, addr.ip6)
            if addr.start_ip and addr.end_ip:
                _add_src_record(name, f"{addr.start_ip}-{addr.end_ip}")
            if addr.fqdn:
                always_candidate_names.add(name)
            if (addr.type or "").lower() == "interface-subnet" and addr.associated_interface:
                for ip_net in iface_subnets.get(addr.associated_interface, ()):
                    _add_src_record(name, ip_net)

    dst_records = list(src_records)
    dst_names = list(src_names)
    for name, vip in vips.items():
        known_names.add(name)
        if vip.extip:
            rid = len(dst_names)
            dst_names.append(name)
            dst_records.append((rid, vip.extip))
        for m_ip in vip.mappedip or ():
            rid = len(dst_names)
            dst_names.append(name)
            dst_records.append((rid, m_ip))

    nodes: list[tuple[str, str, str, str, bool]] = []
    edges: list[tuple[str, str, str, str, str]] = []
    for gname, grp in groups.items():
        known_names.add(gname)
        nodes.append((gname, vdom_key, "address_group", gname, True))
        for member in grp.members or ():
            edges.append((gname, member, "group_membership", "members", "resolved"))
    for vgname, members in vip_groups.items():
        known_names.add(vgname)
        nodes.append((vgname, vdom_key, "vip_group", vgname, True))
        for member in members:
            edges.append((vgname, member, "vip_membership", "members", "resolved"))

    bundle = {
        "addr_by_name": addr_by_name,
        "iface_subnets": iface_subnets,
        "groups": groups,
        "vips": vips,
        "vip_groups": vip_groups,
        "svc_specs": svc_specs,
        "svc_groups": svc_groups,
        "src_ip_index": IPIntervalIndex.build(src_records),
        "src_names": src_names,
        "dst_ip_index": IPIntervalIndex.build(dst_records),
        "dst_names": dst_names,
        "group_graph": ReferenceGraphIndex.build(nodes, edges),
        "known_names": known_names,
        "always_candidate_names": always_candidate_names,
    }
    return bundle


def _fg_candidate_names(
    query: str,
    ip_index: IPIntervalIndex,
    id_to_name: list[str],
    group_graph: ReferenceGraphIndex,
    always_candidate_names: set[str],
) -> set[str] | None:
    hits = ip_index.query_ip(query)
    if not hits and ("." not in query and ":" not in query):
        return None
    matched = {id_to_name[rid] for rid in hits}
    matched.add(query)
    if matched:
        for deps in group_graph.get_dependencies(list(matched), direction="reverse"):
            matched.update(deps)
    matched.update(always_candidate_names)
    return matched


def evaluate_fortigate_policy_lookup(
    config: FortiGateConfig,
    *,
    vdom: str | None = None,
    src_iface: str = "any",
    dst_iface: str = "any",
    src_addr: str = "",
    dst_addr: str = "",
    protocol: str = "any",
    trace_vips: tuple[str, ...] | None = None,
    packet_trace: bool = False,
    src_iface_aliases: tuple[str, ...] = (),
    dst_iface_aliases: tuple[str, ...] = (),
    lookup_cache: PolicyLookupCache | None = None,
) -> dict[str, Any]:
    """Evaluate FortiGate firewall policies top-to-bottom for a 5-tuple query."""
    if not vdom or vdom.lower() == "all":
        scopes = {owned_vdom(policy) for policy in config.firewall.firewall_policies} - {None}
        if len(scopes) > 1:
            return {"vendor": "fortigate", "matched": False, "action": "INDETERMINATE",
                    "reason": "Select a VDOM to evaluate policies in source order.",
                    "match": None, "shadowed": []}
        vdom = next(iter(scopes), None)
    bundle = lookup_cache.get(config, vdom) if lookup_cache is not None else _fg_build_lookup_bundle(config, vdom)
    addr_by_name = bundle["addr_by_name"]
    iface_subnets = bundle["iface_subnets"]
    groups = bundle["groups"]
    vips = bundle["vips"]
    vip_groups = bundle["vip_groups"]
    svc_specs = bundle["svc_specs"]
    svc_groups = bundle["svc_groups"]
    known_names = bundle["known_names"]

    src_i_q = (src_iface or "any").strip().lower()
    dst_i_q = (dst_iface or "any").strip().lower()
    src_q = (src_addr or "").strip()
    dst_q = (dst_addr or "").strip()
    proto_q = (protocol or "any").strip()
    src_ifaces = {src_i_q, *(x.lower() for x in src_iface_aliases)}
    dst_ifaces = {dst_i_q, *(x.lower() for x in dst_iface_aliases)}

    src_candidates = (
        _fg_candidate_names(
            src_q,
            bundle["src_ip_index"],
            bundle["src_names"],
            bundle["group_graph"],
            bundle["always_candidate_names"],
        )
        if src_q and src_q.lower() not in ("any", "all")
        else None
    )
    dst_candidates = (
        _fg_candidate_names(
            dst_q,
            bundle["dst_ip_index"],
            bundle["dst_names"],
            bundle["group_graph"],
            bundle["always_candidate_names"],
        )
        if trace_vips is None and dst_q and dst_q.lower() not in ("any", "all")
        else None
    )

    unresolved_addresses = {
        name for name, rows in addr_by_name.items()
        if any(row.fqdn or row.wildcard or row.wildcard_fqdn or row.country or row.macaddr
               or (row.type or "ipmask") not in {"ipmask", "iprange", "interface-subnet", "ipprefix"}
               for row in rows)
    } if packet_trace else set()
    address_members = {name: [*(group.members or []), *(group.exclude_members or [])] for name, group in groups.items()} if packet_trace else {}
    unresolved_services = {
        svc.name.upper() for svc in config.objects.services if _fg_vdom_matches(owned_vdom(svc), vdom)
        and (any(":" in (value or "") for value in (svc.tcp_portrange, svc.udp_portrange, svc.sctp_portrange))
             or svc.icmptype is not None or svc.icmpcode is not None or svc.name.upper() not in svc_specs)
    } if packet_trace else set()
    matches: list[dict[str, Any]] = []
    for pol in config.firewall.firewall_policies:
        if not _fg_vdom_matches(owned_vdom(pol), vdom):
            continue
        if (pol.status or "enable").lower() == "disable":
            continue

        pol_src_intfs = [x.strip().lower() for x in (pol.srcintf or ["any"])]
        if src_i_q not in ("", "any") and "any" not in pol_src_intfs and not src_ifaces.intersection(pol_src_intfs):
            continue

        pol_dst_intfs = [x.strip().lower() for x in (pol.dstintf or ["any"])]
        if dst_i_q not in ("", "any") and "any" not in pol_dst_intfs and not dst_ifaces.intersection(pol_dst_intfs):
            continue

        src_unknown = packet_trace and contains_unresolved_member(pol.srcaddr, unresolved_addresses, address_members, normalize=str)
        dst_unknown = packet_trace and contains_unresolved_member(pol.dstaddr, unresolved_addresses, address_members, normalize=str)
        isdb_src = packet_trace and (pol.internet_service_src or "").lower() == "enable"
        isdb_dst = packet_trace and (pol.internet_service or "").lower() == "enable"
        if src_q and src_q.lower() not in ("any", "all") and not (src_unknown or isdb_src):
            src_names = pol.srcaddr or pol.srcaddr6 or ["all"]
            if (
                src_candidates is not None
                and (pol.srcaddr_negate or "").lower() != "enable"
                and not any(
                    (n in src_candidates) or (n not in known_names) or (n.lower() in ("all", "any", ""))
                    for n in src_names
                )
            ):
                continue
            src_hit = any(
                _fg_addr_matches(src_q, n, addr_by_name, iface_subnets, groups, None, None)
                for n in src_names
            )
            if (pol.srcaddr_negate or "").lower() == "enable":
                src_hit = not src_hit
            if not src_hit:
                continue

        if trace_vips == () and (pol.match_vip_only or "").lower() == "enable":
            continue

        if dst_q and dst_q.lower() not in ("any", "all") and not (dst_unknown or isdb_dst):
            dst_names = pol.dstaddr or pol.dstaddr6 or ["all"]
            if (
                dst_candidates is not None
                and (pol.dstaddr_negate or "").lower() != "enable"
                and not any(
                    (n in dst_candidates) or (n not in known_names) or (n.lower() in ("all", "any", ""))
                    for n in dst_names
                )
            ):
                continue
            dst_hit = any(
                _fg_addr_matches(dst_q, n, addr_by_name, iface_subnets, groups, vips, vip_groups, trace_vips=trace_vips)
                for n in dst_names
            )
            if (pol.dstaddr_negate or "").lower() == "enable":
                dst_hit = not dst_hit
            if not dst_hit:
                continue

        svc_hit = service_tokens_match(pol.service or ["ALL"], proto_q, svc_specs, svc_groups)
        if (pol.service_negate or "").lower() == "enable" and proto_q.lower() not in ("", "any", "all", "ip"):
            svc_hit = not svc_hit
        svc_unknown = packet_trace and contains_unresolved_member(pol.service, unresolved_services, svc_groups)
        if not svc_hit and not (svc_unknown or isdb_dst):
            continue

        record = _fg_policy_record(pol)
        if packet_trace and (src_unknown or dst_unknown or svc_unknown or (pol.schedule or "always").lower() != "always"
                             or pol.groups or pol.users or pol.fsso_groups or (pol.ztna_status or "").lower() == "enable"
                             or (pol.internet_service or "").lower() == "enable" or (pol.internet_service_src or "").lower() == "enable"):
            record["action"] = "INDETERMINATE"
            record["unresolved_criteria"] = "Address, service, schedule, identity or Internet Service criteria unresolved"
        matches.append(record)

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
