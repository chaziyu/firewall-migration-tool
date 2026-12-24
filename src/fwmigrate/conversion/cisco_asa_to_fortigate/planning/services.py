"""Cisco ASA Service Objects, Service Groups, Protocol Groups, and Port Pairing for FortiOS 7.4.6."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..semantics.traffic_match import PortRange
from ..target.snapshot import canonical_semantic_fingerprint
from .naming import DeterministicNamingRegistry
from .source_scope import ScopedASAConfig

# Explicit, fail-closed ASA named TCP/UDP port table (subset verified from Cisco ASA CLI reference)
ASA_NAMED_PORTS: dict[str, int] = {
    "aol": 5190,
    "bgp": 179,
    "biff": 512,
    "bootpc": 68,
    "bootps": 67,
    "chargen": 19,
    "cifs": 445,
    "citrix-ica": 1494,
    "cmd": 514,
    "ctiqbe": 2748,
    "daytime": 13,
    "discard": 9,
    "dnsix": 195,
    "domain": 53,
    "echo": 7,
    "exec": 512,
    "finger": 79,
    "ftp": 21,
    "ftp-data": 20,
    "gopher": 70,
    "h323": 1720,
    "hostname": 101,
    "http": 80,
    "https": 443,
    "ident": 113,
    "imap4": 143,
    "irc": 194,
    "isakmp": 500,
    "kerberos": 88,
    "klogin": 543,
    "kshell": 544,
    "ldap": 389,
    "ldaps": 636,
    "login": 513,
    "lotusnotes": 1352,
    "lpd": 515,
    "mobile-ip": 434,
    "nameserver": 42,
    "netbios-dgm": 138,
    "netbios-ns": 137,
    "netbios-ssn": 139,
    "nfs": 2049,
    "nntp": 119,
    "ntp": 123,
    "pcanywhere-data": 5631,
    "pcanywhere-status": 5632,
    "pim-auto-rp": 496,
    "pop2": 109,
    "pop3": 110,
    "pptp": 1723,
    "radius": 1645,
    "radius-acct": 1646,
    "rdp": 3389,
    "rip": 520,
    "rsh": 514,
    "rtsp": 554,
    "secureid-udp": 5510,
    "sip": 5060,
    "smtp": 25,
    "snmp": 161,
    "snmptrap": 162,
    "sqlnet": 1521,
    "ssh": 22,
    "sunrpc": 111,
    "syslog": 514,
    "tacacs": 49,
    "talk": 517,
    "telnet": 23,
    "tftp": 69,
    "time": 37,
    "uucp": 540,
    "whois": 43,
    "www": 80,
    "xdmcp": 177,
}

ASA_PROTOCOL_NUMBERS: dict[str, int] = {
    "icmp": 1,
    "igmp": 2,
    "ip": 0,
    "ipinip": 4,
    "tcp": 6,
    "egp": 8,
    "igrp": 9,
    "udp": 17,
    "gre": 47,
    "esp": 50,
    "ah": 51,
    "icmp6": 58,
    "icmpv6": 58,
    "eigrp": 88,
    "ospf": 89,
    "nos": 94,
    "pcp": 108,
    "snp": 109,
    "pim": 103,
    "sctp": 132,
}

ASA_ICMP_TYPES: dict[str, int] = {
    "echo-reply": 0,
    "unreachable": 3,
    "source-quench": 4,
    "redirect": 5,
    "alternate-address": 6,
    "echo": 8,
    "router-advertisement": 9,
    "router-solicitation": 10,
    "time-exceeded": 11,
    "parameter-problem": 12,
    "timestamp-request": 13,
    "timestamp-reply": 14,
    "information-request": 15,
    "information-reply": 16,
    "mask-request": 17,
    "mask-reply": 18,
    "traceroute": 30,
    "conversion-error": 31,
    "mobile-redirect": 32,
}


@dataclass(frozen=True, slots=True)
class ServiceTerm:
    """Normalized protocol + paired source/destination port term."""

    protocol: int  # 6=TCP, 17=UDP, 132=SCTP, 1=ICMP, 58=ICMPv6, 0=IP(any), or IP proto number
    source_ports: tuple[PortRange, ...] = ()
    destination_ports: tuple[PortRange, ...] = ()
    icmp_type: int | None = None
    icmp_code: int | None = None
    protocol_label: str = ""


@dataclass
class ServicePlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    by_source_key: dict[tuple[str | None, str, str], PlannedItem] = field(default_factory=dict)
    terms_by_item: dict[str, tuple[ServiceTerm, ...]] = field(default_factory=dict)


def resolve_port_number(token: str) -> int | None:
    tok = token.strip().lower()
    if tok.isdigit():
        num = int(tok)
        return num if 0 <= num <= 65535 else None
    return ASA_NAMED_PORTS.get(tok)


def port_spec_to_ranges(spec: Any) -> tuple[tuple[PortRange, ...], str | None]:
    if spec is None:
        return (), None
    op = (getattr(spec, "operator", "") or "").lower()
    vals = list(getattr(spec, "values", ()) or ())
    if op == "eq" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None:
            return (), f"Unknown ASA named port '{vals[0]}'"
        return (PortRange(p, p),), None
    if op == "range" and len(vals) == 2:
        p1, p2 = resolve_port_number(vals[0]), resolve_port_number(vals[1])
        if p1 is None or p2 is None or p1 > p2:
            return (), f"Invalid port range '{vals[0]} {vals[1]}'"
        return (PortRange(p1, p2),), None
    if op == "gt" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None or p >= 65535:
            return (), f"Invalid port 'gt {vals[0]}'"
        return (PortRange(p + 1, 65535),), None
    if op == "lt" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None or p <= 1:
            return (), f"Invalid port 'lt {vals[0]}'"
        return (PortRange(0, p - 1),), None
    if op == "neq" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None:
            return (), f"Unknown ASA named port '{vals[0]}'"
        out: list[PortRange] = []
        if p > 0:
            out.append(PortRange(0, p - 1))
        if p < 65535:
            out.append(PortRange(p + 1, 65535))
        return tuple(out), None
    return (), f"Unsupported port operator '{op}' ({vals})"


def _format_fg_portrange(dst_ranges: tuple[PortRange, ...], src_ranges: tuple[PortRange, ...]) -> tuple[str, ...]:
    """Format FortiOS 7.4.6 portrange tokens preserving exact dst:src pairing."""
    def _fmt(pr: PortRange) -> str:
        return str(pr.start) if pr.start == pr.end else f"{pr.start}-{pr.end}"

    if not dst_ranges and not src_ranges:
        return ("1-65535",)
    if not src_ranges:
        return tuple(_fmt(d) for d in dst_ranges)
    if not dst_ranges:
        return tuple(f"1-65535:{_fmt(s)}" for s in src_ranges)
    return tuple(f"{_fmt(d)}:{_fmt(s)}" for d in dst_ranges for s in src_ranges)


def _terms_to_fg_settings(terms: tuple[ServiceTerm, ...]) -> tuple[tuple[tuple[str, tuple[str, ...]], ...], str | None]:
    """Convert one homogeneous or compatible term-set to FortiOS custom service settings, or return error if split needed."""
    if not terms:
        return (), "Empty service definition"

    # Check if splitting is required (e.g. multiple distinct src:dst pairs on same proto, or mixed ICMP + TCP)
    tcp_terms = [t for t in terms if t.protocol == 6]
    udp_terms = [t for t in terms if t.protocol == 17]
    sctp_terms = [t for t in terms if t.protocol == 132]
    icmp_terms = [t for t in terms if t.protocol == 1]
    icmp6_terms = [t for t in terms if t.protocol == 58]
    ip_terms = [t for t in terms if t.protocol not in {6, 17, 132, 1, 58}]

    categories = sum(bool(x) for x in (tcp_terms or udp_terms or sctp_terms, icmp_terms, icmp6_terms, ip_terms))
    if categories > 1:
        return (), "SPLIT_REQUIRED"

    if tcp_terms or udp_terms or sctp_terms:
        # Check for multiple distinct source-port constraints within the same protocol -> must split to preserve pairing
        for plist in (tcp_terms, udp_terms, sctp_terms):
            if len(plist) > 1 and any(t.source_ports for t in plist):
                return (), "SPLIT_REQUIRED"
        settings: list[tuple[str, tuple[str, ...]]] = [("protocol", ("TCP/UDP/SCTP",))]
        if tcp_terms:
            vals = [tok for t in tcp_terms for tok in _format_fg_portrange(t.destination_ports, t.source_ports)]
            settings.append(("tcp-portrange", tuple(dict.fromkeys(vals))))
        if udp_terms:
            vals = [tok for t in udp_terms for tok in _format_fg_portrange(t.destination_ports, t.source_ports)]
            settings.append(("udp-portrange", tuple(dict.fromkeys(vals))))
        if sctp_terms:
            vals = [tok for t in sctp_terms for tok in _format_fg_portrange(t.destination_ports, t.source_ports)]
            settings.append(("sctp-portrange", tuple(dict.fromkeys(vals))))
        return tuple(settings), None

    if icmp_terms:
        if len(icmp_terms) > 1:
            return (), "SPLIT_REQUIRED"
        t = icmp_terms[0]
        settings = [("protocol", ("ICMP",))]
        if t.icmp_type is not None:
            settings.append(("icmptype", (str(t.icmp_type),)))
        if t.icmp_code is not None:
            settings.append(("icmpcode", (str(t.icmp_code),)))
        return tuple(settings), None

    if icmp6_terms:
        if len(icmp6_terms) > 1:
            return (), "SPLIT_REQUIRED"
        t = icmp6_terms[0]
        settings = [("protocol", ("ICMP6",))]
        if t.icmp_type is not None:
            settings.append(("icmptype", (str(t.icmp_type),)))
        if t.icmp_code is not None:
            settings.append(("icmpcode", (str(t.icmp_code),)))
        return tuple(settings), None

    if len(ip_terms) == 1:
        p = ip_terms[0].protocol
        if p == 0:
            return (("protocol", ("IP",)),), None
        return (("protocol", ("IP",)), ("protocol-number", (str(p),))), None

    return (), "SPLIT_REQUIRED"


def _parse_service_port_record(port_obj: Any, default_proto: str | None = None) -> tuple[tuple[ServiceTerm, ...], str | None]:
    raw_proto = (getattr(port_obj, "protocol", None) or default_proto or "").strip().lower()
    if not raw_proto:
        return (), "Missing service protocol"

    protos: list[int] = []
    if raw_proto == "tcp-udp":
        protos = [6, 17]
    elif raw_proto in ASA_PROTOCOL_NUMBERS:
        protos = [ASA_PROTOCOL_NUMBERS[raw_proto]]
    elif raw_proto.isdigit():
        num = int(raw_proto)
        if 0 <= num <= 255:
            protos = [num]
    if not protos:
        return (), f"Unsupported service protocol '{raw_proto}'"

    dst_spec = getattr(port_obj, "destination", None)
    src_spec = getattr(port_obj, "source", None)
    dst_ranges, dst_err = port_spec_to_ranges(dst_spec)
    if dst_err:
        return (), dst_err
    src_ranges, src_err = port_spec_to_ranges(src_spec)
    if src_err:
        return (), src_err

    icmp_type_raw = getattr(port_obj, "icmp_type", None)
    icmp_type: int | None = None
    if icmp_type_raw is not None:
        s = str(icmp_type_raw).strip().lower()
        if s.isdigit():
            icmp_type = int(s)
        elif s in ASA_ICMP_TYPES:
            icmp_type = ASA_ICMP_TYPES[s]
        else:
            return (), f"Unsupported ICMP type '{icmp_type_raw}'"
    icmp_code = getattr(port_obj, "icmp_code", None)

    terms = tuple(
        ServiceTerm(
            protocol=p,
            source_ports=src_ranges if p in {6, 17, 132} else (),
            destination_ports=dst_ranges if p in {6, 17, 132} else (),
            icmp_type=icmp_type if p in {1, 58} else None,
            icmp_code=icmp_code if p in {1, 58} else None,
            protocol_label=raw_proto,
        )
        for p in protos
    )
    return terms, None


def _create_custom_service_item(
    *,
    ctx: str | None,
    source_kind: str,
    raw_name: str,
    terms: tuple[ServiceTerm, ...],
    settings: tuple[tuple[str, tuple[str, ...]], ...],
    naming: DeterministicNamingRegistry,
    target_vdom: str,
    description: str | None = None,
) -> PlannedItem:
    fp = canonical_semantic_fingerprint("firewall service custom", dict(settings))
    alloc = naming.allocate(
        source_context=ctx,
        source_kind=source_kind,
        raw_name=raw_name,
        object_type="service",
        semantic_fingerprint=fp,
    )
    if description:
        settings = (*settings, ("comment", (str(description)[:255],)))
    vstatus = ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED
    return PlannedItem(
        item_id=stable_id("svc", ctx, source_kind, raw_name),
        family="service",
        section="firewall service custom",
        source_references=(raw_name,),
        source_context=ctx,
        target_name=alloc.target_name,
        target_vdom=target_vdom,
        settings=settings,
        planning_status=PlanningStatus.SUPPORTED,
        target_action=TargetAction.CREATE,
        validation_status=vstatus,
        decision_codes=("TARGET_NAME_CONFLICT",) if alloc.target_conflict else (),
        reasons=(f"Target service '{alloc.target_name}' conflicts.",) if alloc.target_conflict else (),
    )


def plan_services_and_groups(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    target_vdom: str,
) -> ServicePlanResult:
    """Plan ASA service objects, service-groups, protocol-groups, and icmp-type-groups."""
    result = ServicePlanResult()
    ctx = scoped.scope.selected_context

    # 1. Service Objects
    for svc in sorted(scoped.service_objects, key=lambda s: s.name):
        all_terms: list[ServiceTerm] = []
        errs: list[str] = []
        for port_entry in getattr(svc, "ports", ()) or ():
            terms, err = _parse_service_port_record(port_entry)
            if err:
                errs.append(err)
            else:
                all_terms.extend(terms)

        if errs or not all_terms:
            reason = "; ".join(errs) if errs else f"Service object '{svc.name}' has no parsed service definitions."
            item_id = stable_id("svc", ctx, "service_object", svc.name)
            item = PlannedItem(
                item_id=item_id,
                family="service",
                section="firewall service custom",
                source_references=(svc.name,),
                source_context=ctx,
                target_name=None,
                target_vdom=target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(item)
            result.by_source_key[(ctx, "service_object", svc.name)] = item
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "svc-err", ctx, svc.name),
                    code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=svc.name,
                    affected_items=(item_id,),
                    reason=reason,
                    required_action="Verify port/protocol semantics and configure custom service manually.",
                )
            )
            continue

        settings, split_err = _terms_to_fg_settings(tuple(all_terms))
        if split_err != "SPLIT_REQUIRED":
            item = _create_custom_service_item(
                ctx=ctx,
                source_kind="service_object",
                raw_name=svc.name,
                terms=tuple(all_terms),
                settings=settings,
                naming=naming,
                target_vdom=target_vdom,
                description=getattr(svc, "description", None),
            )
            result.items.append(item)
            result.by_source_key[(ctx, "service_object", svc.name)] = item
            result.terms_by_item[item.item_id] = tuple(all_terms)
        else:
            # Split into member custom services + service group so port pairing is never lost
            children: list[PlannedItem] = []
            for idx, term in enumerate(all_terms, start=1):
                c_settings, _ = _terms_to_fg_settings((term,))
                c_item = _create_custom_service_item(
                    ctx=ctx,
                    source_kind="service_object_part",
                    raw_name=f"{svc.name}_p{idx}",
                    terms=(term,),
                    settings=c_settings,
                    naming=naming,
                    target_vdom=target_vdom,
                )
                result.items.append(c_item)
                result.terms_by_item[c_item.item_id] = (term,)
                children.append(c_item)
            grp_settings: tuple[tuple[str, tuple[str, ...]], ...] = (
                ("member", tuple(c.target_name for c in children if c.target_name)),
            )
            fp = canonical_semantic_fingerprint("firewall service group", dict(grp_settings))
            alloc = naming.allocate(
                source_context=ctx,
                source_kind="service_object",
                raw_name=svc.name,
                object_type="service_group",
                semantic_fingerprint=fp,
            )
            grp_item = PlannedItem(
                item_id=stable_id("svcgrp", ctx, "service_object", svc.name),
                family="service_group",
                section="firewall service group",
                source_references=(svc.name,),
                source_context=ctx,
                target_name=alloc.target_name,
                target_vdom=target_vdom,
                settings=grp_settings,
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
                dependencies=tuple(c.item_id for c in children),
            )
            result.items.append(grp_item)
            result.by_source_key[(ctx, "service_object", svc.name)] = grp_item
            result.terms_by_item[grp_item.item_id] = tuple(all_terms)

    # 2. Protocol Groups & ICMP Type Groups
    for pgrp in sorted(scoped.protocol_groups, key=lambda g: g.name):
        children: list[PlannedItem] = []
        terms_acc: list[ServiceTerm] = []
        errs: list[str] = []
        for idx, member in enumerate(getattr(pgrp, "members", ()) or (), start=1):
            pnum = ASA_PROTOCOL_NUMBERS.get(str(member).strip().lower())
            if pnum is None and str(member).strip().isdigit():
                pnum = int(str(member).strip())
            if pnum is None:
                errs.append(f"Unsupported protocol-group member '{member}'")
                continue
            term = ServiceTerm(protocol=pnum, protocol_label=str(member))
            c_settings, _ = _terms_to_fg_settings((term,))
            c_item = _create_custom_service_item(
                ctx=ctx,
                source_kind="protocol_group_member",
                raw_name=f"{pgrp.name}_{member}_{idx}",
                terms=(term,),
                settings=c_settings,
                naming=naming,
                target_vdom=target_vdom,
            )
            result.items.append(c_item)
            result.terms_by_item[c_item.item_id] = (term,)
            children.append(c_item)
            terms_acc.append(term)

        grp_id = stable_id("svcgrp", ctx, "protocol_group", pgrp.name)
        if errs or not children:
            reason = "; ".join(errs) or f"Protocol group '{pgrp.name}' has no supported members."
            grp_item = PlannedItem(
                item_id=grp_id,
                family="service_group",
                section="firewall service group",
                source_references=(pgrp.name,),
                source_context=ctx,
                target_name=None,
                target_vdom=target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                dependencies=tuple(c.item_id for c in children),
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(grp_item)
            result.by_source_key[(ctx, "protocol_group", pgrp.name)] = grp_item
        else:
            grp_settings = (("member", tuple(c.target_name for c in children if c.target_name)),)
            fp = canonical_semantic_fingerprint("firewall service group", dict(grp_settings))
            alloc = naming.allocate(
                source_context=ctx,
                source_kind="protocol_group",
                raw_name=pgrp.name,
                object_type="service_group",
                semantic_fingerprint=fp,
            )
            grp_item = PlannedItem(
                item_id=grp_id,
                family="service_group",
                section="firewall service group",
                source_references=(pgrp.name,),
                source_context=ctx,
                target_name=alloc.target_name,
                target_vdom=target_vdom,
                settings=grp_settings,
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
                dependencies=tuple(c.item_id for c in children),
            )
            result.items.append(grp_item)
            result.by_source_key[(ctx, "protocol_group", pgrp.name)] = grp_item
            result.terms_by_item[grp_id] = tuple(terms_acc)

    for igrp in sorted(scoped.icmp_type_groups, key=lambda g: g.name):
        children = []
        terms_acc = []
        errs = []
        for idx, member in enumerate(getattr(igrp, "members", ()) or (), start=1):
            s = str(member).strip().lower()
            itype = int(s) if s.isdigit() else ASA_ICMP_TYPES.get(s)
            if itype is None:
                errs.append(f"Unsupported icmp-type-group member '{member}'")
                continue
            term = ServiceTerm(protocol=1, icmp_type=itype, protocol_label="icmp")
            c_settings, _ = _terms_to_fg_settings((term,))
            c_item = _create_custom_service_item(
                ctx=ctx,
                source_kind="icmp_group_member",
                raw_name=f"{igrp.name}_{s}_{idx}",
                terms=(term,),
                settings=c_settings,
                naming=naming,
                target_vdom=target_vdom,
            )
            result.items.append(c_item)
            result.terms_by_item[c_item.item_id] = (term,)
            children.append(c_item)
            terms_acc.append(term)

        grp_id = stable_id("svcgrp", ctx, "icmp_group", igrp.name)
        if errs or not children:
            reason = "; ".join(errs) or f"ICMP group '{igrp.name}' has no supported members."
            grp_item = PlannedItem(
                item_id=grp_id,
                family="service_group",
                section="firewall service group",
                source_references=(igrp.name,),
                source_context=ctx,
                target_name=None,
                target_vdom=target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                dependencies=tuple(c.item_id for c in children),
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(grp_item)
            result.by_source_key[(ctx, "icmp_group", igrp.name)] = grp_item
        else:
            grp_settings = (("member", tuple(c.target_name for c in children if c.target_name)),)
            fp = canonical_semantic_fingerprint("firewall service group", dict(grp_settings))
            alloc = naming.allocate(
                source_context=ctx,
                source_kind="icmp_group",
                raw_name=igrp.name,
                object_type="service_group",
                semantic_fingerprint=fp,
            )
            grp_item = PlannedItem(
                item_id=grp_id,
                family="service_group",
                section="firewall service group",
                source_references=(igrp.name,),
                source_context=ctx,
                target_name=alloc.target_name,
                target_vdom=target_vdom,
                settings=grp_settings,
                planning_status=PlanningStatus.SUPPORTED,
                target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
                dependencies=tuple(c.item_id for c in children),
            )
            result.items.append(grp_item)
            result.by_source_key[(ctx, "icmp_group", igrp.name)] = grp_item
            result.terms_by_item[grp_id] = tuple(terms_acc)

    # 3. Service Groups (including nested groups and inline service members)
    raw_svc_groups = {g.name: g for g in scoped.service_groups}
    visiting: set[str] = set()
    visited: set[str] = set()

    def _resolve_svc_group(name: str) -> PlannedItem:
        key = (ctx, "service_group", name)
        if key in result.by_source_key:
            return result.by_source_key[key]

        grp = raw_svc_groups[name]
        grp_id = stable_id("svcgrp", ctx, "service_group", name)
        if name in visiting:
            msg = f"Cyclic service-group reference '{name}'"
            item = PlannedItem(
                item_id=grp_id,
                family="service_group",
                section="firewall service group",
                source_references=(name,),
                source_context=ctx,
                target_name=None,
                target_vdom=target_vdom,
                planning_status=PlanningStatus.UNSUPPORTED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                decision_codes=("UNRESOLVED_REFERENCE",),
                reasons=(msg,),
            )
            result.items.append(item)
            result.by_source_key[key] = item
            return item

        visiting.add(name)
        member_items: list[PlannedItem] = []
        terms_acc: list[ServiceTerm] = []
        errs: list[str] = []
        group_proto = getattr(grp, "protocol", None)

        entries = list(getattr(grp, "member_entries", ()) or ())
        if entries:
            for idx, entry in enumerate(entries, start=1):
                mtype = getattr(entry, "type", "")
                mval = getattr(entry, "value", None)
                if mtype == "service_object":
                    obj_item = result.by_source_key.get((ctx, "service_object", str(mval)))
                    if obj_item is None:
                        errs.append(f"Unresolved service_object '{mval}' in group '{name}'")
                    else:
                        member_items.append(obj_item)
                        terms_acc.extend(result.terms_by_item.get(obj_item.item_id, ()))
                elif mtype in {"service_group", "group_object"}:
                    if str(mval) not in raw_svc_groups:
                        errs.append(f"Unresolved service_group '{mval}' in group '{name}'")
                    else:
                        nested = _resolve_svc_group(str(mval))
                        member_items.append(nested)
                        terms_acc.extend(result.terms_by_item.get(nested.item_id, ()))
                else:
                    # Inline port-object / service-object entry
                    terms, err = _parse_service_port_record(entry, default_proto=group_proto)
                    if err:
                        errs.append(err)
                    else:
                        c_settings, split_err = _terms_to_fg_settings(terms)
                        if split_err == "SPLIT_REQUIRED":
                            for tidx, term in enumerate(terms, start=1):
                                t_settings, _ = _terms_to_fg_settings((term,))
                                c_item = _create_custom_service_item(
                                    ctx=ctx,
                                    source_kind="service_group_inline",
                                    raw_name=f"{name}_m{idx}_{tidx}",
                                    terms=(term,),
                                    settings=t_settings,
                                    naming=naming,
                                    target_vdom=target_vdom,
                                )
                                result.items.append(c_item)
                                result.terms_by_item[c_item.item_id] = (term,)
                                member_items.append(c_item)
                                terms_acc.append(term)
                        else:
                            c_item = _create_custom_service_item(
                                ctx=ctx,
                                source_kind="service_group_inline",
                                raw_name=f"{name}_m{idx}",
                                terms=terms,
                                settings=c_settings,
                                naming=naming,
                                target_vdom=target_vdom,
                            )
                            result.items.append(c_item)
                            result.terms_by_item[c_item.item_id] = terms
                            member_items.append(c_item)
                            terms_acc.extend(terms)
        else:
            for idx, port_entry in enumerate(getattr(grp, "service_objects", ()) or (), start=1):
                terms, err = _parse_service_port_record(port_entry, default_proto=group_proto)
                if err:
                    errs.append(err)
                else:
                    for tidx, term in enumerate(terms, start=1):
                        t_settings, _ = _terms_to_fg_settings((term,))
                        c_item = _create_custom_service_item(
                            ctx=ctx,
                            source_kind="service_group_inline",
                            raw_name=f"{name}_m{idx}_{tidx}",
                            terms=(term,),
                            settings=t_settings,
                            naming=naming,
                            target_vdom=target_vdom,
                        )
                        result.items.append(c_item)
                        result.terms_by_item[c_item.item_id] = (term,)
                        member_items.append(c_item)
                        terms_acc.append(term)

        visiting.discard(name)
        visited.add(name)

        if errs or not member_items or any(m.planning_status is not PlanningStatus.SUPPORTED for m in member_items):
            reason = "; ".join(dict.fromkeys(errs)) or f"Service group '{name}' has blocked or empty members."
            item = PlannedItem(
                item_id=grp_id,
                family="service_group",
                section="firewall service group",
                source_references=(name,),
                source_context=ctx,
                target_name=None,
                target_vdom=target_vdom,
                planning_status=PlanningStatus.MANUAL_REQUIRED,
                target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED,
                dependencies=tuple(m.item_id for m in member_items),
                decision_codes=("UNSUPPORTED_SOURCE_FEATURE",),
                reasons=(reason,),
            )
            result.items.append(item)
            result.by_source_key[key] = item
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "svcgrp-err", ctx, name),
                    code="UNSUPPORTED_SOURCE_FEATURE",
                    severity="blocker",
                    source_context=ctx,
                    source_reference=name,
                    affected_items=(grp_id,),
                    reason=reason,
                    required_action="Resolve unsupported or missing service-group members before conversion.",
                )
            )
            return item

        grp_settings = (("member", tuple(m.target_name for m in member_items if m.target_name)),)
        fp = canonical_semantic_fingerprint("firewall service group", dict(grp_settings))
        alloc = naming.allocate(
            source_context=ctx,
            source_kind="service_group",
            raw_name=name,
            object_type="service_group",
            semantic_fingerprint=fp,
        )
        item = PlannedItem(
            item_id=grp_id,
            family="service_group",
            section="firewall service group",
            source_references=(name,),
            source_context=ctx,
            target_name=alloc.target_name,
            target_vdom=target_vdom,
            settings=grp_settings,
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
            dependencies=tuple(m.item_id for m in member_items),
            decision_codes=("TARGET_NAME_CONFLICT",) if alloc.target_conflict else (),
        )
        result.items.append(item)
        result.by_source_key[key] = item
        result.terms_by_item[grp_id] = tuple(terms_acc)
        return item

    for grp_name in sorted(raw_svc_groups):
        if grp_name not in visited:
            _resolve_svc_group(grp_name)

    result.decisions.extend(naming.decisions)
    return result


def resolve_acl_service_to_target(
    rule: Any,
    svc_plan: ServicePlanResult,
    naming: DeterministicNamingRegistry,
    *,
    source_context: str | None,
    target_vdom: str,
) -> tuple[str | None, str | None, tuple[ServiceTerm, ...], str | None]:
    """Resolve ACL rule protocol + ports to (target_service_name, dep_item_id, terms, blocker_reason)."""
    proto_obj = getattr(rule, "protocol_object", None)
    proto_ref_type = getattr(rule, "protocol_reference_type", None)

    if proto_obj:
        if proto_ref_type == "object":
            item = svc_plan.by_source_key.get((source_context, "service_object", proto_obj))
            if item is None:
                return None, None, (), f"Unresolved service object '{proto_obj}'"
            terms = svc_plan.terms_by_item.get(item.item_id, ())
            if item.planning_status is not PlanningStatus.SUPPORTED:
                return None, item.item_id, terms, "; ".join(item.reasons) or f"Service object '{proto_obj}' blocked"
            return item.target_name, item.item_id, terms, None
        for kind in ("service_group", "protocol_group"):
            item = svc_plan.by_source_key.get((source_context, kind, proto_obj))
            if item is not None:
                terms = svc_plan.terms_by_item.get(item.item_id, ())
                if item.planning_status is not PlanningStatus.SUPPORTED:
                    return None, item.item_id, terms, "; ".join(item.reasons) or f"Group '{proto_obj}' blocked"
                return item.target_name, item.item_id, terms, None
        return None, None, (), f"Unresolved protocol/service object '{proto_obj}'"

    proto = (getattr(rule, "protocol", None) or "").strip().lower()
    src_port = getattr(rule, "source_port", None)
    dst_port = getattr(rule, "destination_port", None)

    if dst_port and getattr(dst_port, "object_name", None):
        kind = "service_group" if getattr(dst_port, "operator", None) == "object-group" else "service_object"
        item = svc_plan.by_source_key.get((source_context, kind, dst_port.object_name))
        if item is None:
            return None, None, (), f"Unresolved destination port reference '{dst_port.object_name}'"
        terms = svc_plan.terms_by_item.get(item.item_id, ())
        if item.planning_status is not PlanningStatus.SUPPORTED:
            return None, item.item_id, terms, "; ".join(item.reasons)
        return item.target_name, item.item_id, terms, None

    if src_port and getattr(src_port, "object_name", None):
        return None, None, (), f"Source port object-group '{src_port.object_name}' requires manual decomposition"

    if proto == "ip" and not src_port and not dst_port:
        return "ALL", None, (ServiceTerm(protocol=0, protocol_label="ip"),), None

    if proto in {"tcp", "udp", "sctp"} and not src_port and not dst_port:
        builtin = {"tcp": "ALL_TCP", "udp": "ALL_UDP"}.get(proto)
        pnum = ASA_PROTOCOL_NUMBERS[proto]
        if builtin:
            return builtin, None, (ServiceTerm(protocol=pnum, protocol_label=proto),), None

    if proto == "icmp" and not getattr(rule, "icmp_type", None) and not getattr(rule, "icmp_object_group", None):
        return "ALL_ICMP", None, (ServiceTerm(protocol=1, protocol_label="icmp"),), None

    if proto in {"icmp6", "icmpv6"} and not getattr(rule, "icmp_type", None) and not getattr(rule, "icmp_object_group", None):
        return "ALL_ICMP6", None, (ServiceTerm(protocol=58, protocol_label="icmp6"),), None

    if getattr(rule, "icmp_object_group", None):
        item = svc_plan.by_source_key.get((source_context, "icmp_group", rule.icmp_object_group))
        if item is None:
            return None, None, (), f"Unresolved ICMP object-group '{rule.icmp_object_group}'"
        terms = svc_plan.terms_by_item.get(item.item_id, ())
        if item.planning_status is not PlanningStatus.SUPPORTED:
            return None, item.item_id, terms, "; ".join(item.reasons)
        return item.target_name, item.item_id, terms, None

    # Inline service synthesis
    pnum = ASA_PROTOCOL_NUMBERS.get(proto)
    if pnum is None and proto.isdigit() and 0 <= int(proto) <= 255:
        pnum = int(proto)
    if pnum is None:
        return None, None, (), f"Unsupported ACL protocol '{proto}'"

    src_ranges, src_err = port_spec_to_ranges(src_port)
    if src_err:
        return None, None, (), src_err
    dst_ranges, dst_err = port_spec_to_ranges(dst_port)
    if dst_err:
        return None, None, (), dst_err

    icmp_type: int | None = None
    if getattr(rule, "icmp_type", None):
        s = str(rule.icmp_type).strip().lower()
        icmp_type = int(s) if s.isdigit() else ASA_ICMP_TYPES.get(s)
        if icmp_type is None:
            return None, None, (), f"Unsupported ACL ICMP type '{rule.icmp_type}'"

    term = ServiceTerm(
        protocol=pnum,
        source_ports=src_ranges,
        destination_ports=dst_ranges,
        icmp_type=icmp_type,
        icmp_code=getattr(rule, "icmp_code", None),
        protocol_label=proto,
    )
    settings, split_err = _terms_to_fg_settings((term,))
    if split_err:
        return None, None, (), f"Inline ACL service requires manual decomposition ({split_err})"

    canon = f"{proto}_d{'-'.join(f'{r.start}_{r.end}' for r in dst_ranges) or 'any'}_s{'-'.join(f'{r.start}_{r.end}' for r in src_ranges) or 'any'}_i{icmp_type if icmp_type is not None else 'any'}"
    fp = canonical_semantic_fingerprint("firewall service custom", dict(settings))
    alloc = naming.allocate_inline(
        source_context=source_context,
        prefix="asa_svc",
        canonical_value=canon,
        object_type="service",
        semantic_fingerprint=fp,
    )
    key = (source_context, "inline_service", alloc.raw_name)
    if key in svc_plan.by_source_key:
        existing = svc_plan.by_source_key[key]
        return existing.target_name, existing.item_id, (term,), None

    item = PlannedItem(
        item_id=stable_id("svc", source_context, "inline", alloc.target_name),
        family="service",
        section="firewall service custom",
        source_references=(f"inline:{proto}",),
        source_context=source_context,
        target_name=alloc.target_name,
        target_vdom=target_vdom,
        settings=settings,
        planning_status=PlanningStatus.SUPPORTED,
        target_action=TargetAction.CREATE,
        validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
    )
    svc_plan.items.append(item)
    svc_plan.by_source_key[key] = item
    svc_plan.terms_by_item[item.item_id] = (term,)
    return item.target_name, item.item_id, (term,), None
