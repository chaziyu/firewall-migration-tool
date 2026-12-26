"""Packet-level equivalence test suite for Cisco ASA -> Palo Alto PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Interface, IPv4Network, ip_address, ip_network
import shlex
from typing import Any

from fwmigrate.conversion.cisco_asa_to_palo_alto import ASAPAMigrationOptions
from fwmigrate.conversion.cisco_asa_to_palo_alto.application import generate_all_ready, prepare_design
from fwmigrate.vendors.cisco_asa.source_report import extract_cisco_asa_source


@dataclass(frozen=True)
class PacketCase:
    ingress_interface: str
    src_ip: str
    dst_ip: str
    proto: int  # 6=tcp, 17=udp, 1=icmp
    src_port: int
    dst_port: int


@dataclass(frozen=True)
class PacketOutcome:
    action: str  # "allow" | "deny"
    egress_interface: str | None
    translated_src: str
    translated_dst: str
    translated_dst_port: int


def _clean_pan_snap():
    return {
        "version": "11.1",
        "is_panorama": False,
        "available_vsys": ["vsys1"],
        "present_sections": [
            ("interface", "vsys1"),
            ("zone", "vsys1"),
            ("address", "vsys1"),
            ("address-group", "vsys1"),
            ("service", "vsys1"),
            ("service-group", "vsys1"),
            ("schedule", "vsys1"),
            ("static-route", "vsys1"),
            ("nat-rule", "vsys1"),
            ("security-rule", "vsys1"),
        ],
        "objects": [
            {"section": "interface", "vsys": "vsys1", "name": "ethernet1/1", "values": {}},
            {"section": "interface", "vsys": "vsys1", "name": "ethernet1/2", "values": {}},
            {"section": "interface", "vsys": "vsys1", "name": "ethernet1/3", "values": {}},
        ],
    }


def _asa_resolve_addr_intervals(endpoint: Any, config: Any) -> list[tuple[int, int]]:
    if endpoint is None:
        return []
    etype = (getattr(endpoint, "type", "") or "").lower()
    val = (getattr(endpoint, "value", "") or "").strip()
    if etype == "any":
        return [(0, (1 << 32) - 1)]
    if etype in {"host", "inline"}:
        net = ip_network(val, strict=False)
        return [(int(net.network_address), int(net.broadcast_address))]
    if etype == "object":
        for obj in config.network_objects:
            if obj.name == val:
                otype = (obj.type or "").lower()
                if otype == "host":
                    ip = int(ip_address(obj.value.strip()))
                    return [(ip, ip)]
                if otype in {"subnet", "network"}:
                    net = ip_network(obj.value.strip(), strict=False)
                    return [(int(net.network_address), int(net.broadcast_address))]
                if otype == "range":
                    a, b = [int(ip_address(x.strip())) for x in obj.value.split("-", 1)]
                    return [(a, b)]
    if etype == "object-group":
        out: list[tuple[int, int]] = []
        for grp in config.network_groups:
            if grp.name == val:
                for m in getattr(grp, "member_entries", ()) or ():
                    mtype = m.get("type") if isinstance(m, dict) else getattr(m, "type", "")
                    mval = m.get("value") if isinstance(m, dict) else getattr(m, "value", "")
                    class _Ep:
                        def __init__(self, t: str, v: str) -> None:
                            self.type = "object" if t == "network_object" else "object-group" if t == "network_group" else "inline"
                            self.value = v
                    out.extend(_asa_resolve_addr_intervals(_Ep(mtype, mval), config))
        return out
    return []


def _ip_in_intervals(ip_str: str, intervals: list[tuple[int, int]]) -> bool:
    v = int(ip_address(ip_str))
    return any(lo <= v <= hi for lo, hi in intervals)


def _asa_nat_addr_match(ip_str: str, token: str | None, config: Any) -> bool:
    if not token or token.lower() in {"any", "any4"}:
        return True
    try:
        net = ip_network(token, strict=False)
        return ip_address(ip_str) in net
    except ValueError:
        pass
    class _Ep:
        def __init__(self, t: str, v: str) -> None:
            self.type = t
            self.value = v
    iv = _asa_resolve_addr_intervals(_Ep("object", token), config)
    if iv and _ip_in_intervals(ip_str, iv):
        return True
    ivg = _asa_resolve_addr_intervals(_Ep("object-group", token), config)
    return _ip_in_intervals(ip_str, ivg)


def _asa_single_host_ip(token: str | None, config: Any) -> str | None:
    if not token:
        return None
    try:
        return str(IPv4Address(token.strip()))
    except ValueError:
        pass
    for obj in config.network_objects:
        if obj.name == token and (obj.type or "").lower() == "host":
            return obj.value.strip()
    return None


def _asa_port_num(tok: str | None) -> int | None:
    if not tok:
        return None
    if tok.isdigit():
        return int(tok)
    return {"https": 443, "http": 80, "ssh": 22, "domain": 53}.get(tok.lower())


def _asa_ace_service_matches(ace: Any, proto: int, dst_port: int) -> bool:
    ap = (getattr(ace, "protocol", None) or "").lower()
    if ap in {"ip", ""}:
        return True
    if ap == "icmp":
        return proto == 1
    if ap == "tcp" and proto != 6:
        return False
    if ap == "udp" and proto != 17:
        return False
    if ap not in {"tcp", "udp"}:
        return False
    dport = getattr(ace, "destination_port", None)
    if dport is None:
        return True
    op = (getattr(dport, "operator", None) or "").lower()
    ports = [_asa_port_num(str(p)) for p in (getattr(dport, "values", ()) or ())]
    if op == "eq" and ports and ports[0] is not None:
        return dst_port == ports[0]
    if op == "range" and len(ports) >= 2 and ports[0] is not None and ports[1] is not None:
        return ports[0] <= dst_port <= ports[1]
    return False


def _asa_route_lookup(dst_ip: str, config: Any, derived: Any) -> str | None:
    ip_obj = IPv4Address(dst_ip)
    candidates: list[tuple[int, int, str]] = []
    for iface in config.interfaces:
        if iface.nameif and iface.ip and iface.mask and not getattr(iface, "shutdown", False):
            net = IPv4Network(f"{iface.ip}/{iface.mask}", strict=False)
            if ip_obj in net:
                candidates.append((net.prefixlen, 0, iface.nameif))
    for rt in getattr(getattr(derived, "routes", None), "routes", ()) or ():
        if rt.normalized_destination and rt.interface:
            net = IPv4Network(rt.normalized_destination, strict=False)
            if ip_obj in net:
                candidates.append((net.prefixlen, int(rt.effective_administrative_distance), rt.interface))
    if not candidates:
        return None
    best = max(candidates, key=lambda c: (c[0], -c[1]))
    return best[2]


def evaluate_asa_packet(analysis: Any, pkt: PacketCase) -> PacketOutcome:
    """Evaluate a packet directly against Cisco ASA source/derived semantics."""
    cfg = analysis.config
    derived = analysis.derived
    ifaces_by_nameif = {i.nameif: i for i in cfg.interfaces if i.nameif}
    in_iface = ifaces_by_nameif[pkt.ingress_interface]

    t_src = pkt.src_ip
    t_dst = pkt.dst_ip
    t_dport = pkt.dst_port

    # 1) Evaluate ASA NAT rules in effective_order (Section 1 -> 2 -> 3)
    nat_rows = sorted(
        getattr(getattr(derived, "nat", None), "rules", ()) or (),
        key=lambda r: (r.effective_order if r.effective_order is not None else 10**9),
    )
    pre_egress = _asa_route_lookup(pkt.dst_ip, cfg, derived)
    for tr in nat_rows:
        rule = tr.source_rule
        if getattr(rule, "inactive", False):
            continue
        is_obj_static = rule.syntax_family == "object" and rule.source_mode == "static"
        is_dst_static = rule.destination_mode == "static"
        if rule.identity_nat:
            if rule.source_interface in {None, "any", pkt.ingress_interface} and rule.destination_interface in {None, "any", pre_egress}:
                if _asa_nat_addr_match(pkt.src_ip, rule.real_source, cfg) and _asa_nat_addr_match(pkt.dst_ip, rule.real_destination, cfg):
                    break
            continue
        if is_obj_static or is_dst_static:
            ext_iface = rule.destination_interface if is_obj_static else rule.source_interface
            ext_tok = rule.mapped_source if is_obj_static else rule.mapped_destination
            real_tok = rule.real_source if is_obj_static else rule.real_destination
            if ext_iface in {None, "any", pkt.ingress_interface} and _asa_nat_addr_match(pkt.dst_ip, ext_tok, cfg):
                proto_ok = True
                if rule.service_protocol:
                    want_p = 6 if rule.service_protocol.lower() == "tcp" else 17
                    ext_p = _asa_port_num(rule.translated_service)
                    real_p = _asa_port_num(rule.original_service)
                    proto_ok = (pkt.proto == want_p) and (ext_p is None or pkt.dst_port == ext_p)
                    if proto_ok and real_p is not None:
                        t_dport = real_p
                if proto_ok:
                    real_ip = _asa_single_host_ip(real_tok, cfg)
                    if real_ip:
                        t_dst = real_ip
                    break
            continue
        if rule.source_mode == "dynamic":
            if rule.source_interface in {None, "any", pkt.ingress_interface} and rule.destination_interface in {None, "any", pre_egress}:
                if _asa_nat_addr_match(pkt.src_ip, rule.real_source, cfg) and _asa_nat_addr_match(pkt.dst_ip, rule.real_destination, cfg):
                    if rule.mapped_source_mode == "interface" and rule.destination_interface in ifaces_by_nameif:
                        t_src = ifaces_by_nameif[rule.destination_interface].ip
                    break

    # 2) ASA routes on real (post-DNAT) destination IP
    egress = _asa_route_lookup(t_dst, cfg, derived)

    # 3) ASA inbound ACL -> global ACL -> security-level implicit default
    # Note: ASA ACLs match pre-SNAT source IP and real (post-DNAT) destination IP/port.
    inbound_acl = next(
        (b.acl_name for b in cfg.acl_bindings if (b.direction or "").lower() == "in" and b.interface == pkt.ingress_interface),
        None,
    )
    global_acl = next((b.acl_name for b in cfg.acl_bindings if (b.direction or "").lower() == "global"), None)

    def _eval_acl(acl_name: str) -> str | None:
        aces = sorted(
            [r for r in cfg.access_rules if r.acl_name == acl_name],
            key=lambda r: (r.source_order or 10**9, r.source_line_number or 10**9, r.id),
        )
        for ace in aces:
            if getattr(ace, "inactive", False):
                continue
            src_iv = _asa_resolve_addr_intervals(ace.source_endpoint, cfg)
            dst_iv = _asa_resolve_addr_intervals(ace.destination_endpoint, cfg)
            if _ip_in_intervals(pkt.src_ip, src_iv) and _ip_in_intervals(t_dst, dst_iv) and _asa_ace_service_matches(ace, pkt.proto, t_dport):
                return "allow" if ace.action.lower() == "permit" else "deny"
        return None

    decision: str | None = None
    if inbound_acl:
        decision = _eval_acl(inbound_acl)
    if decision is None and global_acl:
        decision = _eval_acl(global_acl)
    if decision is None:
        if inbound_acl or global_acl:
            decision = "deny"
        elif egress and egress in ifaces_by_nameif:
            out_iface = ifaces_by_nameif[egress]
            same_inter = bool(getattr(cfg.system_settings, "same_security_inter", False))
            if in_iface.security_level is not None and out_iface.security_level is not None:
                if in_iface.security_level > out_iface.security_level or (
                    in_iface.security_level == out_iface.security_level and same_inter
                ):
                    decision = "allow"
                else:
                    decision = "deny"
            else:
                decision = "deny"
        else:
            decision = "deny"

    return PacketOutcome(
        action=decision,
        egress_interface=egress,
        translated_src=t_src,
        translated_dst=t_dst,
        translated_dst_port=t_dport,
    )


def evaluate_pan_set_packet(
    commands: tuple[str, ...],
    zone_to_asa_iface: dict[str, str],
    pkt: PacketCase,
    *,
    vsys: str = "vsys1",
    vr: str = "default",
) -> PacketOutcome:
    """Evaluate a packet directly against emitted PAN-OS 11.1 `.set` CLI commands."""
    iface_zones: dict[str, str] = {}
    iface_ips: dict[str, list[IPv4Interface]] = {}
    static_routes: dict[str, dict[str, Any]] = {}
    addresses: dict[str, list[tuple[int, int]]] = {}
    addr_groups: dict[str, list[str]] = {}
    services: dict[str, tuple[int, int, int]] = {}
    service_groups: dict[str, list[str]] = {}
    nat_rules: list[dict[str, Any]] = []
    nat_by_name: dict[str, dict[str, Any]] = {}
    sec_rules: list[dict[str, Any]] = []
    sec_by_name: dict[str, dict[str, Any]] = {}

    for line in commands:
        if not line or line.startswith("#"):
            continue
        tok = shlex.split(line)
        if not tok or tok[0] != "set":
            continue
        rest = tok[1:]
        if rest[:2] == ["vsys", vsys]:
            rest = rest[2:]

        if rest[:2] == ["network", "interface"] and "ip" in rest:
            ip_idx = rest.index("ip")
            ifname = rest[rest.index("units") + 1] if "units" in rest else rest[3]
            iface_ips.setdefault(ifname, []).append(IPv4Interface(rest[ip_idx + 1]))
        elif len(rest) >= 5 and rest[0] == "zone" and rest[2:4] == ["network", "layer3"]:
            iface_zones[rest[4]] = rest[1]
        elif rest[:5] == ["network", "virtual-router", vr, "routing-table", "ip"] and len(rest) >= 8 and rest[5] == "static-route":
            rt = static_routes.setdefault(rest[6], {"admin_dist": 10})
            if rest[7] == "destination":
                rt["dest"] = IPv4Network(rest[8], strict=False)
            elif rest[7] == "interface":
                rt["iface"] = rest[8]
            elif rest[7] == "admin-dist":
                rt["admin_dist"] = int(rest[8])
        elif rest[0] == "address" and len(rest) >= 4:
            if rest[2] == "ip-netmask":
                net = IPv4Network(rest[3], strict=False)
                addresses[rest[1]] = [(int(net.network_address), int(net.broadcast_address))]
            elif rest[2] == "ip-range":
                a, b = [int(IPv4Address(x)) for x in rest[3].split("-", 1)]
                addresses[rest[1]] = [(a, b)]
        elif rest[0] == "address-group" and len(rest) >= 4 and rest[2] == "static":
            addr_groups.setdefault(rest[1], []).extend(rest[3:])
        elif rest[0] == "service" and len(rest) >= 6 and rest[2] == "protocol" and rest[4] == "port":
            pnum = 6 if rest[3] == "tcp" else 17 if rest[3] == "udp" else 0
            p_str = rest[5]
            if "-" in p_str:
                lo, hi = [int(x) for x in p_str.split("-", 1)]
            else:
                lo = hi = int(p_str)
            services[rest[1]] = (pnum, lo, hi)
        elif rest[0] == "service-group" and len(rest) >= 4 and rest[2] == "members":
            service_groups.setdefault(rest[1], []).extend(rest[3:])
        elif rest[:3] == ["rulebase", "nat", "rules"] and len(rest) >= 5:
            rname = rest[3]
            if rname not in nat_by_name:
                rec = {"name": rname, "from": [], "to": [], "source": [], "destination": [], "service": []}
                nat_by_name[rname] = rec
                nat_rules.append(rec)
            rec = nat_by_name[rname]
            attr = rest[4]
            if attr in {"from", "to", "source", "destination", "service"}:
                rec[attr].extend(rest[5:])
            elif attr == "disabled":
                rec["disabled"] = rest[5] == "yes"
            elif rest[4:8] == ["source-translation", "dynamic-ip-and-port", "interface-address", "interface"]:
                rec["snat_iface"] = rest[8]
            elif rest[4:6] == ["destination-translation", "translated-address"]:
                rec["dnat_ip"] = rest[6]
            elif rest[4:6] == ["destination-translation", "translated-port"]:
                rec["dnat_port"] = int(rest[6])
        elif rest[:3] == ["rulebase", "security", "rules"] and len(rest) >= 5:
            rname = rest[3]
            if rname not in sec_by_name:
                rec = {"name": rname, "from": [], "to": [], "source": [], "destination": [], "application": [], "service": []}
                sec_by_name[rname] = rec
                sec_rules.append(rec)
            rec = sec_by_name[rname]
            attr = rest[4]
            if attr in {"from", "to", "source", "destination", "application", "service"}:
                rec[attr].extend(rest[5:])
            elif attr == "action":
                rec["action"] = rest[5]
            elif attr == "disabled":
                rec["disabled"] = rest[5] == "yes"

    def _pan_addr_match(ip_str: str, names: list[str]) -> bool:
        v = int(IPv4Address(ip_str))
        for n in names:
            if n == "any":
                return True
            if n in addresses and any(lo <= v <= hi for lo, hi in addresses[n]):
                return True
            if n in addr_groups and _pan_addr_match(ip_str, addr_groups[n]):
                return True
        return False

    def _pan_svc_match(proto: int, dport: int, svc_names: list[str], app_names: list[str]) -> bool:
        if "icmp" in app_names and proto == 1:
            return True
        if app_names and "any" not in app_names and "icmp" not in app_names:
            return False
        for s in svc_names:
            if s in {"any", "application-default"}:
                return True
            if s in services:
                p, lo, hi = services[s]
                if p == proto and lo <= dport <= hi:
                    return True
            if s in service_groups and _pan_svc_match(proto, dport, service_groups[s], app_names):
                return True
        return False

    def _pan_route_lookup(dst_ip: str) -> tuple[str | None, str | None]:
        ip_obj = IPv4Address(dst_ip)
        cands: list[tuple[int, int, str, str]] = []
        for ifname, ifaces in iface_ips.items():
            for if_obj in ifaces:
                if ip_obj in if_obj.network:
                    cands.append((if_obj.network.prefixlen, 0, ifname, iface_zones[ifname]))
        for rt in static_routes.values():
            if "dest" in rt and "iface" in rt and ip_obj in rt["dest"]:
                ifname = rt["iface"]
                cands.append((rt["dest"].prefixlen, rt["admin_dist"], ifname, iface_zones[ifname]))
        if not cands:
            return None, None
        best = max(cands, key=lambda c: (c[0], -c[1]))
        return best[2], best[3]

    asa_to_pan_iface = {v: k for k, v in zone_to_asa_iface.items()}
    in_pan_if = next((ifname for ifname, z in iface_zones.items() if zone_to_asa_iface.get(z) == pkt.ingress_interface), None)
    assert in_pan_if is not None, f"Missing PAN-OS interface for {pkt.ingress_interface}"
    from_zone = iface_zones[in_pan_if]

    # 1) Pre-NAT route lookup -> pre-NAT destination zone
    _, pre_dst_zone = _pan_route_lookup(pkt.dst_ip)

    # 2) PAN-OS NAT rule evaluation (first match)
    t_src = pkt.src_ip
    t_dst = pkt.dst_ip
    t_dport = pkt.dst_port
    for nr in nat_rules:
        if nr.get("disabled"):
            continue
        if from_zone not in nr["from"] and "any" not in nr["from"]:
            continue
        if pre_dst_zone not in nr["to"] and "any" not in nr["to"]:
            continue
        if not _pan_addr_match(pkt.src_ip, nr["source"]):
            continue
        if not _pan_addr_match(pkt.dst_ip, nr["destination"]):
            continue
        if not _pan_svc_match(pkt.proto, pkt.dst_port, nr["service"], ["any"]):
            continue
        if "snat_iface" in nr and iface_ips.get(nr["snat_iface"]):
            t_src = str(iface_ips[nr["snat_iface"]][0].ip)
        if "dnat_ip" in nr:
            t_dst = nr["dnat_ip"]
        if "dnat_port" in nr:
            t_dport = nr["dnat_port"]
        break

    # 3) Post-NAT route lookup -> post-NAT destination zone
    post_if, post_dst_zone = _pan_route_lookup(t_dst)

    # 4) PAN-OS Security policy evaluation (pre-NAT IPs/ports + post-NAT destination zone)
    decision: str | None = None
    for sr in sec_rules:
        if sr.get("disabled"):
            continue
        if from_zone not in sr["from"] and "any" not in sr["from"]:
            continue
        if post_dst_zone not in sr["to"] and "any" not in sr["to"]:
            continue
        if not _pan_addr_match(pkt.src_ip, sr["source"]):
            continue
        if not _pan_addr_match(pkt.dst_ip, sr["destination"]):
            continue
        if not _pan_svc_match(pkt.proto, pkt.dst_port, sr["service"], sr["application"]):
            continue
        decision = "allow" if sr["action"] == "allow" else "deny"
        break

    if decision is None:
        decision = "allow" if from_zone == post_dst_zone else "deny"

    egress_asa = zone_to_asa_iface.get(post_dst_zone) if post_dst_zone else None
    if egress_asa is None and post_if in asa_to_pan_iface:
        egress_asa = post_if
    return PacketOutcome(
        action=decision,
        egress_interface=egress_asa,
        translated_src=t_src,
        translated_dst=t_dst,
        translated_dst_port=t_dport,
    )


def _assert_packets_equivalent(
    cfg: str,
    cases: list[tuple[PacketCase, str]],
    *,
    generate_implicit: bool = False,
) -> None:
    analysis = extract_cisco_asa_source(cfg)
    zone_map = {"inside": "trust", "outside": "untrust", "dmz": "dmz"}
    iface_map = {"inside": "ethernet1/1", "outside": "ethernet1/2", "dmz": "ethernet1/3"}
    opts = ASAPAMigrationOptions(
        interface_mapping=iface_map,
        zone_mapping=zone_map,
        authorized_configure_interfaces=("ethernet1/1", "ethernet1/2", "ethernet1/3"),
        allow_default_route_egress=True,
        generate_implicit_security_level_policies=generate_implicit,
    )
    prepared = prepare_design(analysis, opts, "packet-eq")
    artifact = generate_all_ready(prepared, "packet-eq")
    plan = prepared["_plan"]
    blocked_rows = [row for row in prepared["draft"]["configuration"] if row["render_disposition"] == "BLOCK"]
    assert not blocked_rows, f"Blocked items: {blocked_rows}"
    assert not plan.deployment_blockers, f"Blockers: {plan.deployment_blockers}"
    zone_to_asa = {v: k for k, v in zone_map.items()}
    commands = tuple(artifact["commands"])

    for pkt, expected_action in cases:
        asa_out = evaluate_asa_packet(analysis, pkt)
        pan_out = evaluate_pan_set_packet(commands, zone_to_asa, pkt)
        assert asa_out.action == expected_action, f"ASA mismatch for {pkt}: {asa_out}"
        assert pan_out == asa_out, f"PAN-OS != ASA for {pkt}: pan={pan_out} vs asa={asa_out}"


def test_packet_equivalence_static_dnat_and_static_pat():
    cfg = """
interface GigabitEthernet0/0
  nameif dmz
  security-level 50
  ip address 10.20.20.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 203.0.113.1 255.255.255.0
route outside 0.0.0.0 0.0.0.0 203.0.113.254 1
object network WEB_ONE_TO_ONE
  host 10.20.20.10
  nat (dmz,outside) static 203.0.113.10
object network APP_PAT
  host 10.20.20.20
  nat (dmz,outside) static 203.0.113.20 service tcp 443 8443
access-list OUTSIDE_IN extended permit tcp any object WEB_ONE_TO_ONE eq 443
access-list OUTSIDE_IN extended deny tcp host 198.51.100.99 object APP_PAT eq 443
access-list OUTSIDE_IN extended permit tcp any object APP_PAT eq 443
access-group OUTSIDE_IN in interface outside
"""
    _assert_packets_equivalent(
        cfg,
        [
            (PacketCase("outside", "198.51.100.5", "203.0.113.10", 6, 41000, 443), "allow"),
            (PacketCase("outside", "198.51.100.5", "203.0.113.10", 6, 41001, 80), "deny"),
            (PacketCase("outside", "198.51.100.5", "10.20.20.99", 6, 41002, 443), "deny"),
            (PacketCase("outside", "198.51.100.5", "203.0.113.20", 6, 41003, 8443), "allow"),
            (PacketCase("outside", "198.51.100.99", "203.0.113.20", 6, 41004, 8443), "deny"),
        ],
    )


def test_packet_equivalence_dynamic_pat_identity_nat_and_deny_precedence():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.0
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
object network LAN
  subnet 10.1.0.0 255.255.255.0
object network PARTNER
  subnet 172.30.0.0 255.255.0.0
nat (inside,outside) source static LAN LAN destination static PARTNER PARTNER
nat (inside,outside) after-auto source dynamic LAN interface
access-list INSIDE_IN extended deny tcp host 10.1.0.99 203.0.113.0 255.255.255.0 eq 443
access-list INSIDE_IN extended permit tcp 10.1.0.0 255.255.255.0 203.0.113.0 255.255.255.0 eq 443
access-list INSIDE_IN extended permit tcp 10.1.0.0 255.255.255.0 172.30.0.0 255.255.0.0 eq 443
access-group INSIDE_IN in interface inside
"""
    _assert_packets_equivalent(
        cfg,
        [
            # Identity NAT exemption: src remains 10.1.0.10
            (PacketCase("inside", "10.1.0.10", "172.30.1.50", 6, 51000, 443), "allow"),
            # Dynamic interface PAT: src translated to 198.51.100.1
            (PacketCase("inside", "10.1.0.10", "203.0.113.10", 6, 51001, 443), "allow"),
            # Explicit deny before permit
            (PacketCase("inside", "10.1.0.99", "203.0.113.10", 6, 51002, 443), "deny"),
            # Negative port check
            (PacketCase("inside", "10.1.0.10", "203.0.113.10", 6, 51003, 22), "deny"),
        ],
    )


def test_packet_equivalence_global_acl_fallback():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.0
interface GigabitEthernet0/2
  nameif dmz
  security-level 50
  ip address 172.16.0.1 255.255.255.0
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
access-list INSIDE_IN extended permit tcp 10.1.0.0 255.255.255.0 172.16.0.0 255.255.255.0 eq 80
access-group INSIDE_IN in interface inside
access-list GLOBAL_ACL extended permit tcp any 203.0.113.0 255.255.255.0 eq 443
access-group GLOBAL_ACL global
"""
    _assert_packets_equivalent(
        cfg,
        [
            # Permitted by interface ACL
            (PacketCase("inside", "10.1.0.5", "172.16.0.10", 6, 50000, 80), "allow"),
            # Permitted via global ACL fallback
            (PacketCase("inside", "10.1.0.5", "203.0.113.10", 6, 50001, 443), "allow"),
            # Interface without inbound ACL still uses global ACL
            (PacketCase("dmz", "172.16.0.5", "203.0.113.10", 6, 50002, 443), "allow"),
            # Implicit deny after global ACL (even from high-to-low!)
            (PacketCase("inside", "10.1.0.5", "203.0.113.10", 6, 50003, 22), "deny"),
        ],
    )


def test_packet_equivalence_implicit_security_level_policies():
    cfg = """
interface GigabitEthernet0/0
  nameif inside
  security-level 100
  ip address 10.1.0.1 255.255.255.0
interface GigabitEthernet0/1
  nameif outside
  security-level 0
  ip address 198.51.100.1 255.255.255.0
interface GigabitEthernet0/2
  nameif dmz
  security-level 100
  ip address 172.16.0.1 255.255.255.0
route outside 0.0.0.0 0.0.0.0 198.51.100.2 1
"""
    _assert_packets_equivalent(
        cfg,
        [
            # High (100) -> Low (0) implicitly permitted on ASA
            (PacketCase("inside", "10.1.0.5", "203.0.113.10", 6, 50000, 443), "allow"),
            # Low (0) -> High (100) implicitly denied
            (PacketCase("outside", "203.0.113.10", "10.1.0.5", 6, 50001, 443), "deny"),
            # Equal security-level (100 -> 100) without same-security-traffic permit inter-interface denied
            (PacketCase("inside", "10.1.0.5", "172.16.0.5", 6, 50002, 443), "deny"),
        ],
        generate_implicit=True,
    )
