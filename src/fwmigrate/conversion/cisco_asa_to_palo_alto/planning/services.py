"""Cisco ASA Services, Protocol Groups, and Port Pairing -> PAN-OS 11.1 Services & Applications."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..semantics.traffic_match import PortRange
from ..target.capabilities import PANOS_VERIFIED_PROTOCOL_APPLICATIONS
from ..target.snapshot import canonical_pan_fingerprint
from .naming import DeterministicNamingRegistry
from .source_scope import ScopedASAConfig

ASA_NAMED_PORTS: dict[str, int] = {
    "aol": 5190, "bgp": 179, "biff": 512, "bootpc": 68, "bootps": 67, "chargen": 19,
    "cifs": 445, "citrix-ica": 1494, "cmd": 514, "daytime": 13, "discard": 9,
    "domain": 53, "echo": 7, "exec": 512, "finger": 79, "ftp": 21, "ftp-data": 20,
    "h323": 1720, "http": 80, "https": 443, "ident": 113, "imap4": 143, "irc": 194,
    "isakmp": 500, "kerberos": 88, "ldap": 389, "ldaps": 636, "login": 513,
    "lotusnotes": 1352, "lpd": 515, "netbios-dgm": 138, "netbios-ns": 137, "netbios-ssn": 139,
    "nfs": 2049, "nntp": 119, "ntp": 123, "pop2": 109, "pop3": 110, "pptp": 1723,
    "radius": 1645, "radius-acct": 1646, "rdp": 3389, "rip": 520, "rsh": 514, "rtsp": 554,
    "sip": 5060, "smtp": 25, "snmp": 161, "snmptrap": 162, "sqlnet": 1521, "ssh": 22,
    "sunrpc": 111, "syslog": 514, "tacacs": 49, "talk": 517, "telnet": 23, "tftp": 69,
    "whois": 43, "www": 80,
}

ASA_PROTOCOL_NUMBERS: dict[str, int] = {
    "ip": 0, "icmp": 1, "igmp": 2, "ipinip": 4, "tcp": 6, "udp": 17, "gre": 47,
    "esp": 50, "ah": 51, "icmp6": 58, "icmpv6": 58, "eigrp": 88, "ospf": 89, "pim": 103, "sctp": 132,
}


@dataclass(frozen=True, slots=True)
class PANServiceTerm:
    protocol: int
    source_ports: tuple[PortRange, ...] = ()
    destination_ports: tuple[PortRange, ...] = ()
    protocol_label: str = ""


@dataclass
class ServicePlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    by_source_key: dict[tuple[str | None, str, str], PlannedItem] = field(default_factory=dict)
    terms_by_item: dict[str, tuple[PANServiceTerm, ...]] = field(default_factory=dict)
    # item_id -> (applications_tuple, service_names_tuple)
    policy_refs_by_item: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = field(default_factory=dict)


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
        return ((PortRange(p, p),), None) if p is not None else ((), f"Unknown port '{vals[0]}'")
    if op == "range" and len(vals) == 2:
        p1, p2 = resolve_port_number(vals[0]), resolve_port_number(vals[1])
        return ((PortRange(p1, p2),), None) if (p1 is not None and p2 is not None and p1 <= p2) else ((), f"Invalid port range '{vals}'")
    if op == "gt" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        return ((PortRange(p + 1, 65535),), None) if (p is not None and p < 65535) else ((), f"Invalid port 'gt {vals[0]}'")
    if op == "lt" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        return ((PortRange(0, p - 1),), None) if (p is not None and p > 1) else ((), f"Invalid port 'lt {vals[0]}'")
    if op == "neq" and len(vals) == 1:
        p = resolve_port_number(vals[0])
        if p is None:
            return (), f"Unknown port '{vals[0]}'"
        out = []
        if p > 0:
            out.append(PortRange(0, p - 1))
        if p < 65535:
            out.append(PortRange(p + 1, 65535))
        return tuple(out), None
    return (), f"Unsupported port operator '{op}'"


def _fmt_pan_ports(ranges: tuple[PortRange, ...]) -> str:
    if not ranges:
        return "0-65535"
    return ",".join(str(r.start) if r.start == r.end else f"{r.start}-{r.end}" for r in ranges)


def _create_pan_service(
    *,
    ctx: str | None,
    source_kind: str,
    raw_name: str,
    term: PANServiceTerm,
    naming: DeterministicNamingRegistry,
    target_vsys: str,
) -> tuple[PlannedItem | None, str | None, str | None]:
    """Create one single-protocol PAN-OS service object (tcp/udp) or return verified application name."""
    if term.protocol in {6, 17}:
        proto_str = "tcp" if term.protocol == 6 else "udp"
        dst_str = _fmt_pan_ports(term.destination_ports)
        fields: dict[str, Any] = {"protocol": proto_str, "port": dst_str}
        if term.source_ports:
            fields["source-port"] = _fmt_pan_ports(term.source_ports)
        fp = canonical_pan_fingerprint("service", fields)
        alloc = naming.allocate(
            source_context=ctx,
            source_kind=source_kind,
            raw_name=raw_name,
            object_type="service",
            semantic_fingerprint=fp,
        )
        paths: list[tuple[str, ...]] = [("service", alloc.target_name, "protocol", proto_str, "port", dst_str)]
        if "source-port" in fields:
            paths.append(("service", alloc.target_name, "protocol", proto_str, "source-port", fields["source-port"]))
        item = PlannedItem(
            item_id=stable_id("pan_svc", ctx, source_kind, raw_name),
            family="service",
            section="service",
            source_references=(raw_name,),
            source_context=ctx,
            target_name=alloc.target_name,
            target_vsys=target_vsys,
            set_paths=tuple(paths),
            canonical_fields=tuple(sorted(fields.items())),
            planning_status=PlanningStatus.SUPPORTED,
            target_action=TargetAction.CREATE,
            validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
            decision_codes=("TARGET_NAME_CONFLICT",) if alloc.target_conflict else (),
        )
        return item, None, None

    if term.protocol == 0:
        return None, "any", None

    app = PANOS_VERIFIED_PROTOCOL_APPLICATIONS.get(term.protocol)
    if app:
        return None, app, None

    return None, None, f"Non-TCP/UDP protocol '{term.protocol_label or term.protocol}' has no verified PAN-OS application mapping (cannot fall back to application any + service any)."


def _parse_port_entry(port_obj: Any, default_proto: str | None = None) -> tuple[tuple[PANServiceTerm, ...], str | None]:
    raw_proto = (getattr(port_obj, "protocol", None) or default_proto or "").strip().lower()
    if not raw_proto:
        return (), "Missing protocol"
    protos: list[int] = []
    if raw_proto == "tcp-udp":
        protos = [6, 17]
    elif raw_proto in ASA_PROTOCOL_NUMBERS:
        protos = [ASA_PROTOCOL_NUMBERS[raw_proto]]
    elif raw_proto.isdigit() and 0 <= int(raw_proto) <= 255:
        protos = [int(raw_proto)]
    if not protos:
        return (), f"Unsupported protocol '{raw_proto}'"

    dst_r, derr = port_spec_to_ranges(getattr(port_obj, "destination", None))
    if derr:
        return (), derr
    src_r, serr = port_spec_to_ranges(getattr(port_obj, "source", None))
    if serr:
        return (), serr
    return tuple(PANServiceTerm(p, src_r if p in {6, 17} else (), dst_r if p in {6, 17} else (), raw_proto) for p in protos), None


def plan_services(
    scoped: ScopedASAConfig,
    naming: DeterministicNamingRegistry,
    target_vsys: str,
) -> ServicePlanResult:
    result = ServicePlanResult()
    ctx = scoped.scope.selected_context

    for svc in sorted(scoped.service_objects, key=lambda s: s.name):
        terms: list[PANServiceTerm] = []
        errs: list[str] = []
        for pe in getattr(svc, "ports", ()) or ():
            t, e = _parse_port_entry(pe)
            if e:
                errs.append(e)
            else:
                terms.extend(t)
        if errs or not terms:
            reason = "; ".join(errs) or f"Service '{svc.name}' is empty."
            iid = stable_id("pan_svc", ctx, "service_object", svc.name)
            it = PlannedItem(
                item_id=iid, family="service", section="service", source_references=(svc.name,),
                source_context=ctx, target_name=None, target_vsys=target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(reason,),
            )
            result.items.append(it)
            result.by_source_key[(ctx, "service_object", svc.name)] = it
            continue

        if len(terms) == 1:
            c_item, app_name, map_err = _create_pan_service(
                ctx=ctx, source_kind="service_object", raw_name=svc.name, term=terms[0], naming=naming, target_vsys=target_vsys
            )
            if map_err:
                iid = stable_id("pan_svc", ctx, "service_object", svc.name)
                it = PlannedItem(
                    item_id=iid, family="service", section="service", source_references=(svc.name,),
                    source_context=ctx, target_name=None, target_vsys=target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(map_err,),
                )
                result.items.append(it)
                result.by_source_key[(ctx, "service_object", svc.name)] = it
            elif c_item is not None:
                result.items.append(c_item)
                result.by_source_key[(ctx, "service_object", svc.name)] = c_item
                result.terms_by_item[c_item.item_id] = (terms[0],)
                result.policy_refs_by_item[c_item.item_id] = (("any",), (c_item.target_name or "any",))
            else:
                # App-only verified protocol
                iid = stable_id("pan_appref", ctx, svc.name)
                it = PlannedItem(
                    item_id=iid, family="service", section="service", source_references=(svc.name,),
                    source_context=ctx, target_name=app_name, target_vsys=target_vsys,
                    planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.NONE, validation_status=ValidationStatus.VERIFIED,
                )
                result.items.append(it)
                result.by_source_key[(ctx, "service_object", svc.name)] = it
                result.terms_by_item[iid] = (terms[0],)
                result.policy_refs_by_item[iid] = ((app_name or "any",), ("application-default" if app_name != "any" else "any",))
        else:
            # Mixed TCP/UDP or multi-pair -> split into individual single-protocol service objects + service-group
            children: list[PlannedItem] = []
            apps: list[str] = []
            for idx, t in enumerate(terms, start=1):
                c_item, app_name, map_err = _create_pan_service(
                    ctx=ctx, source_kind="service_object_part", raw_name=f"{svc.name}_{t.protocol_label or t.protocol}_{idx}",
                    term=t, naming=naming, target_vsys=target_vsys,
                )
                if map_err:
                    errs.append(map_err)
                elif c_item is not None:
                    result.items.append(c_item)
                    children.append(c_item)
                elif app_name:
                    apps.append(app_name)
            if errs or (children and apps):
                reason = "; ".join(errs) or f"Service '{svc.name}' mixes TCP/UDP ports and non-TCP/UDP applications; split manually."
                gid = stable_id("pan_svcgrp", ctx, "service_object", svc.name)
                it = PlannedItem(
                    item_id=gid, family="service_group", section="service-group", source_references=(svc.name,),
                    source_context=ctx, target_name=None, target_vsys=target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(reason,),
                )
                result.items.append(it)
                result.by_source_key[(ctx, "service_object", svc.name)] = it
            else:
                mnames = tuple(c.target_name for c in children if c.target_name)
                fields = {"members": mnames}
                fp = canonical_pan_fingerprint("service-group", fields)
                alloc = naming.allocate(source_context=ctx, source_kind="service_object", raw_name=svc.name, object_type="service_group", semantic_fingerprint=fp)
                gid = stable_id("pan_svcgrp", ctx, "service_object", svc.name)
                git = PlannedItem(
                    item_id=gid, family="service_group", section="service-group", source_references=(svc.name,),
                    source_context=ctx, target_name=alloc.target_name, target_vsys=target_vsys,
                    set_paths=tuple(("service-group", alloc.target_name, "members", mn) for mn in mnames),
                    canonical_fields=(("members", mnames),),
                    planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                    validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
                    dependencies=tuple(c.item_id for c in children),
                )
                result.items.append(git)
                result.by_source_key[(ctx, "service_object", svc.name)] = git
                result.terms_by_item[gid] = tuple(terms)
                result.policy_refs_by_item[gid] = (("any",), (alloc.target_name,))

    # Service groups
    raw_grps = {g.name: g for g in scoped.service_groups}
    for gname in sorted(raw_grps):
        grp = raw_grps[gname]
        gid = stable_id("pan_svcgrp", ctx, "service_group", gname)
        children: list[PlannedItem] = []
        terms_acc: list[PANServiceTerm] = []
        errs: list[str] = []
        for idx, entry in enumerate(getattr(grp, "member_entries", ()) or (), start=1):
            mtype = getattr(entry, "type", "")
            mval = getattr(entry, "value", None)
            if mtype == "service_object":
                sub = result.by_source_key.get((ctx, "service_object", str(mval)))
                if sub is None or sub.planning_status is not PlanningStatus.SUPPORTED:
                    errs.append(f"Unresolved/blocked member '{mval}' in '{gname}'")
                else:
                    children.append(sub)
                    terms_acc.extend(result.terms_by_item.get(sub.item_id, ()))
            else:
                ts, err = _parse_port_entry(entry, default_proto=getattr(grp, "protocol", None))
                if err:
                    errs.append(err)
                else:
                    for tidx, t in enumerate(ts, start=1):
                        ci, _, merr = _create_pan_service(
                            ctx=ctx, source_kind="service_group_inline", raw_name=f"{gname}_m{idx}_{tidx}",
                            term=t, naming=naming, target_vsys=target_vsys,
                        )
                        if merr or ci is None:
                            errs.append(merr or "Non-TCP/UDP member in service-group")
                        else:
                            result.items.append(ci)
                            children.append(ci)
                            terms_acc.append(t)
        if errs or not children:
            reason = "; ".join(dict.fromkeys(errs)) or f"Service group '{gname}' cannot be represented."
            git = PlannedItem(
                item_id=gid, family="service_group", section="service-group", source_references=(gname,),
                source_context=ctx, target_name=None, target_vsys=target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_SOURCE_FEATURE",), reasons=(reason,),
            )
            result.items.append(git)
            result.by_source_key[(ctx, "service_group", gname)] = git
        else:
            mnames = tuple(c.target_name for c in children if c.target_name)
            fields = {"members": mnames}
            fp = canonical_pan_fingerprint("service-group", fields)
            alloc = naming.allocate(source_context=ctx, source_kind="service_group", raw_name=gname, object_type="service_group", semantic_fingerprint=fp)
            git = PlannedItem(
                item_id=gid, family="service_group", section="service-group", source_references=(gname,),
                source_context=ctx, target_name=alloc.target_name, target_vsys=target_vsys,
                set_paths=tuple(("service-group", alloc.target_name, "members", mn) for mn in mnames),
                canonical_fields=(("members", mnames),),
                planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
                dependencies=tuple(c.item_id for c in children),
            )
            result.items.append(git)
            result.by_source_key[(ctx, "service_group", gname)] = git
            result.terms_by_item[gid] = tuple(terms_acc)
            result.policy_refs_by_item[gid] = (("any",), (alloc.target_name,))

    return result


def resolve_acl_service_to_pan(
    rule: Any,
    svc_plan: ServicePlanResult,
    naming: DeterministicNamingRegistry,
    *,
    ctx: str | None,
    target_vsys: str,
) -> tuple[tuple[str, ...], tuple[str, ...], str | None, tuple[PANServiceTerm, ...], str | None]:
    """Return (applications, service_names, dep_item_id, terms, blocker_reason)."""
    proto_obj = getattr(rule, "protocol_object", None)
    if proto_obj:
        for kind in ("service_object", "service_group"):
            it = svc_plan.by_source_key.get((ctx, kind, proto_obj))
            if it is not None:
                if it.planning_status is not PlanningStatus.SUPPORTED:
                    return (), (), it.item_id, (), "; ".join(it.reasons) or f"Service '{proto_obj}' blocked"
                apps, svcs = svc_plan.policy_refs_by_item.get(it.item_id, (("any",), (it.target_name or "any",)))
                return apps, svcs, it.item_id if it.target_action is not TargetAction.NONE else None, svc_plan.terms_by_item.get(it.item_id, ()), None
        return (), (), None, (), f"Unresolved service/protocol object '{proto_obj}'"

    proto = (getattr(rule, "protocol", None) or "").strip().lower()
    src_port = getattr(rule, "source_port", None)
    dst_port = getattr(rule, "destination_port", None)

    if dst_port and getattr(dst_port, "object_name", None):
        kind = "service_group" if getattr(dst_port, "operator", None) == "object-group" else "service_object"
        it = svc_plan.by_source_key.get((ctx, kind, dst_port.object_name))
        if it is None or it.planning_status is not PlanningStatus.SUPPORTED:
            return (), (), None, (), f"Unresolved/blocked service port object '{dst_port.object_name}'"
        apps, svcs = svc_plan.policy_refs_by_item.get(it.item_id, (("any",), (it.target_name or "any",)))
        return apps, svcs, it.item_id, svc_plan.terms_by_item.get(it.item_id, ()), None

    if proto == "ip" and not src_port and not dst_port:
        return ("any",), ("any",), None, (PANServiceTerm(0, protocol_label="ip"),), None

    pnum = ASA_PROTOCOL_NUMBERS.get(proto)
    if pnum is None and proto.isdigit() and 0 <= int(proto) <= 255:
        pnum = int(proto)
    if pnum is None:
        return (), (), None, (), f"Unsupported protocol '{proto}'"

    if pnum not in {6, 17}:
        app = PANOS_VERIFIED_PROTOCOL_APPLICATIONS.get(pnum)
        if not app:
            return (), (), None, (), f"Protocol '{proto}' has no verified PAN-OS application mapping."
        return (app,), ("application-default",), None, (PANServiceTerm(pnum, protocol_label=proto),), None

    src_r, serr = port_spec_to_ranges(src_port)
    dst_r, derr = port_spec_to_ranges(dst_port)
    if serr or derr:
        return (), (), None, (), serr or derr

    term = PANServiceTerm(pnum, src_r, dst_r, proto)
    canon = f"{proto}_d{_fmt_pan_ports(dst_r)}_s{'any' if not src_r else _fmt_pan_ports(src_r)}"
    proto_str = "tcp" if pnum == 6 else "udp"
    fields: dict[str, Any] = {"protocol": proto_str, "port": _fmt_pan_ports(dst_r)}
    if src_r:
        fields["source-port"] = _fmt_pan_ports(src_r)
    fp = canonical_pan_fingerprint("service", fields)
    alloc = naming.allocate_inline(source_context=ctx, prefix="asa_svc", canonical_value=canon, object_type="service", semantic_fingerprint=fp)
    key = (ctx, "inline_service", alloc.raw_name)
    if key in svc_plan.by_source_key:
        existing = svc_plan.by_source_key[key]
        return ("any",), (existing.target_name or "any",), existing.item_id, (term,), None

    paths: list[tuple[str, ...]] = [("service", alloc.target_name, "protocol", proto_str, "port", fields["port"])]
    if "source-port" in fields:
        paths.append(("service", alloc.target_name, "protocol", proto_str, "source-port", fields["source-port"]))
    item = PlannedItem(
        item_id=stable_id("pan_svc", ctx, "inline", alloc.target_name),
        family="service", section="service", source_references=(f"inline:{proto}",),
        source_context=ctx, target_name=alloc.target_name, target_vsys=target_vsys,
        set_paths=tuple(paths), canonical_fields=tuple(sorted(fields.items())),
        planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
        validation_status=ValidationStatus.CONFLICT if alloc.target_conflict else ValidationStatus.VERIFIED,
    )
    svc_plan.items.append(item)
    svc_plan.by_source_key[key] = item
    svc_plan.terms_by_item[item.item_id] = (term,)
    return ("any",), (item.target_name or "any",), item.item_id, (term,), None
