"""Cisco ASA NAT -> PAN-OS 11.1 NAT Rules and Pre-NAT/Post-NAT TranslationIndex."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from ipaddress import IPv4Address
from typing import Any

from ..models import MigrationDecision, PlannedItem, PlanningStatus, TargetAction, ValidationStatus, stable_id
from ..options import ASAPAMigrationOptions
from ..semantics.address_space import AddressSpace
from ..semantics.nat_overlap import TranslationIndexEntry, detect_pan_nat_conflicts
from ..semantics.traffic_match import PortRange
from .naming import DeterministicNamingRegistry
from .objects import ObjectPlanResult
from .services import ASA_NAMED_PORTS, ServicePlanResult
from .source_scope import ScopedASAConfig
from .topology import PANInterfaceBinding, TopologyPlanResult


@dataclass
class NATPlanResult:
    items: list[PlannedItem] = field(default_factory=list)
    decisions: list[MigrationDecision] = field(default_factory=list)
    translation_index: list[TranslationIndexEntry] = field(default_factory=list)
    precedence_table: list[dict[str, Any]] = field(default_factory=list)


def _resolve_addr(name: str | None, objects: ObjectPlanResult, ctx: str | None) -> tuple[AddressSpace, str | None, str | None]:
    if not name or name.lower() in {"any", "any4"}:
        return AddressSpace.any_v4(), "any", None
    if name.lower() == "any6":
        return AddressSpace.any_v6(), "any", None
    if name.lower() == "interface":
        return AddressSpace.unknown("ipv4", "Interface IP"), None, None
    try:
        if "/" in name:
            return AddressSpace.from_cidr(name), name, None
        return AddressSpace.from_host(name), name, None
    except ValueError:
        pass
    for kind in ("network_object", "network_group"):
        it = objects.by_source_key.get((ctx, kind, name))
        if it is not None:
            sp = objects.address_spaces.get(it.item_id, AddressSpace.unknown())
            if it.planning_status is not PlanningStatus.SUPPORTED:
                return AddressSpace.unknown(), it.target_name, f"NAT address '{name}' is blocked"
            return sp, it.target_name, None
    return AddressSpace.unknown("unknown", f"Unresolved NAT address '{name}'"), None, f"Unresolved NAT address '{name}'"


def _resolve_port(tok: str | None, svc_plan: ServicePlanResult, ctx: str | None) -> tuple[int | None, PortRange | None, str | None]:
    if not tok:
        return None, None, None
    s = tok.strip()
    if s.isdigit():
        p = int(s)
        if not 1 <= p <= 65535:
            return None, None, f"Invalid NAT port '{s}'"
        return None, PortRange(p, p), None
    if s.lower() in ASA_NAMED_PORTS:
        p = ASA_NAMED_PORTS[s.lower()]
        return None, PortRange(p, p), None
    svc = svc_plan.by_source_key.get((ctx, "service_object", s))
    if svc is not None:
        terms = svc_plan.terms_by_item.get(svc.item_id, ())
        if len(terms) == 1 and len(terms[0].destination_ports) == 1 and not terms[0].source_ports:
            return terms[0].protocol, terms[0].destination_ports[0], None
    return None, None, f"Unresolved NAT port '{s}'"


def _binding(name: str | None, topo: TopologyPlanResult) -> PANInterfaceBinding | None:
    if not name or name.lower() == "any":
        return None
    return topo.bindings_by_nameif.get(name) or topo.bindings_by_hw.get(name)


def _single_ip_str(sp: AddressSpace) -> str | None:
    if sp.is_unknown or sp.is_empty or sp.family != "ipv4" or len(sp.intervals) != 1:
        return None
    lo, hi = sp.intervals[0]
    if lo != hi:
        return None
    return str(IPv4Address(lo))


def plan_nat(
    scoped: ScopedASAConfig,
    derived: Any,
    naming: DeterministicNamingRegistry,
    objects: ObjectPlanResult,
    services: ServicePlanResult,
    topology: TopologyPlanResult,
    options: ASAPAMigrationOptions,
) -> NATPlanResult:
    result = NATPlanResult()
    ctx = scoped.scope.selected_context
    derived_nat = getattr(derived, "nat", None)
    nat_rows = [r for r in (getattr(derived_nat, "rules", ()) or ()) if r.source_context == ctx]
    ordered_rows = sorted(
        nat_rows,
        key=lambda r: (
            r.effective_order is None,
            r.effective_order if r.effective_order is not None else 10**9,
            r.source_order if r.source_order is not None else 10**9,
            getattr(r.source_rule, "name", ""),
        ),
    )

    index_rows = {}
    for seq, tr in enumerate(ordered_rows, start=1):
        rule = tr.source_rule
        rname = getattr(rule, "name", f"nat_{seq}")
        iid = stable_id("pan_nat", ctx, rname, tr.source_order)
        index_rows[iid] = (rname, tr.effective_order if tr.ordering_status == "KNOWN" and tr.ordering_inputs.determinable and tr.effective_order is not None else -1, bool(rule.inactive))
        result.precedence_table.append({"rule_name": rname, "section": tr.section, "effective_order": tr.effective_order, "ordering_status": tr.ordering_status})

        if not tr.ordering_inputs.determinable or tr.ordering_status != "KNOWN" or tr.effective_order is None:
            reason = "; ".join(tr.issues) or f"ASA NAT rule '{rname}' ordering is undetermined."
            result.items.append(
                PlannedItem(
                    item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                    source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("NAT_ORDER_UNDETERMINED",), reasons=(reason,),
                )
            )
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-nat-ord", iid), code="NAT_ORDER_UNDETERMINED",
                    severity="blocker", source_context=ctx, source_reference=rname, affected_items=(iid,),
                    reason=reason, required_action="Resolve ASA NAT ordering before migration.",
                )
            )
            result.translation_index.append(
                TranslationIndexEntry(
                    iid, rname, "unsupported", -1, AddressSpace.unknown(), AddressSpace.unknown(),
                    AddressSpace.unknown(), AddressSpace.unknown(), None, None, None, None,
                    "any", "any", "any", "identity", bool(rule.inactive), True,
                )
            )
            continue

        if (rule.nat_exemption or rule.dns or rule.net_to_net or rule.raw_options or rule.pat_pool_options
                or rule.extraction_status == "PARSE_ERROR"):
            reason = f"ASA NAT rule '{rname}' uses legacy, unparsed or unsupported translation options (nat0/dns/net-to-net/PAT options)."
            result.items.append(
                PlannedItem(
                    item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                    source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_NAT_SEMANTICS",), reasons=(reason,),
                )
            )
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-nat-opt", iid), code="UNSUPPORTED_NAT_SEMANTICS",
                    severity="blocker", source_context=ctx, source_reference=rname, affected_items=(iid,),
                    reason=reason, required_action="Migrate manually to PAN-OS NAT.",
                )
            )
            continue

        src_b = _binding(rule.source_interface, topology)
        dst_b = _binding(rule.destination_interface, topology)
        if (rule.source_interface and rule.source_interface.lower() != "any" and src_b is None) or (
            rule.destination_interface and rule.destination_interface.lower() != "any" and dst_b is None
        ):
            reason = f"ASA NAT '{rname}' references unmapped interface."
            result.items.append(
                PlannedItem(
                    item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                    source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("MISSING_INTERFACE_MAPPING",), reasons=(reason,),
                )
            )
            continue

        from_zone = src_b.target_zone if src_b else "any"
        to_zone = dst_b.target_zone if dst_b else "any"
        deps = tuple(b.item_id for b in (src_b, dst_b) if b is not None)

        rs_sp, rs_name, rs_err = _resolve_addr(rule.real_source, objects, ctx)
        ms_sp, ms_name, ms_err = _resolve_addr(rule.mapped_source, objects, ctx)
        rd_sp, rd_name, rd_err = _resolve_addr(rule.real_destination, objects, ctx)
        md_sp, md_name, md_err = _resolve_addr(rule.mapped_destination, objects, ctx)
        if any(e for e in (rs_err, ms_err, rd_err, md_err)):
            reason = "; ".join(e for e in (rs_err, ms_err, rd_err, md_err) if e)
            result.items.append(
                PlannedItem(
                    item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                    source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.UNSUPPORTED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("UNRESOLVED_REFERENCE",), reasons=(reason,),
                )
            )
            continue

        is_twice = rule.syntax_family == "manual" and rule.destination_mode is not None
        src_ident = bool(rule.identity_nat) or (rule.real_source and rule.mapped_source and rs_sp == ms_sp and not rs_sp.is_unknown)
        dst_ident = bool(rule.real_destination and rule.mapped_destination and rd_sp == md_sp and not rd_sp.is_unknown)

        if is_twice and (getattr(rule, "service_operand_1", None) or getattr(rule, "service_operand_2", None)
                         or (not src_ident and not dst_ident)
                         or (src_ident and not dst_ident and (not rule.unidirectional or rule.route_lookup or src_b is None or dst_b is None))):
            reason = f"Twice NAT '{rname}' uses coupled translation, service operands, or unverified destination NAT direction/route lookup; blocked by fail-closed policy."
            result.items.append(
                PlannedItem(
                    item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                    source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                    planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                    validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_NAT_SEMANTICS",), reasons=(reason,),
                )
            )
            result.decisions.append(
                MigrationDecision(
                    decision_id=stable_id("dec", "pan-twice", iid), code="UNSUPPORTED_NAT_SEMANTICS",
                    severity="blocker", source_context=ctx, source_reference=rname, affected_items=(iid,),
                    reason=reason, required_action="Manually verify combined SNAT+DNAT PAN-OS rule.",
                )
            )
            continue

        if (getattr(rule, "service_operand_1", None) or getattr(rule, "service_operand_2", None)
                or (rule.source_mode == "dynamic" or (src_ident and (not is_twice or dst_ident)))
                and (rule.original_service or rule.translated_service or rule.service_protocol)):
            result.items.append(PlannedItem(
                item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                reasons=("Service-constrained source/identity NAT requires exact match translation.",),
            ))
            continue

        nat_alloc = naming.allocate(source_context=ctx, source_kind="nat_rule", raw_name=f"nat_{seq}_{rname}", object_type="nat_rule")
        tname = nat_alloc.target_name
        base_path = ("rulebase", "nat", "rules", tname)

        # A) Identity / No-NAT
        if src_ident and (not is_twice or dst_ident):
            paths = [
                (*base_path, "from", from_zone),
                (*base_path, "to", to_zone),
                (*base_path, "source", rs_name or "any"),
                (*base_path, "destination", rd_name or "any"),
                (*base_path, "service", "any"),
                (*base_path, "nat-type", "ipv4"),
            ]
            if rule.inactive:
                paths.append((*base_path, "disabled", "yes"))
            result.items.append(
                PlannedItem(
                    item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                    source_context=ctx, target_name=tname, target_vsys=options.target_vsys,
                    set_paths=tuple(paths), planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE, validation_status=ValidationStatus.VERIFIED,
                    dependencies=deps, source_order=tr.effective_order, metadata=(("nat_kind", "no_nat"),),
                )
            )
            result.translation_index.append(
                TranslationIndexEntry(
                    iid, rname, "no_nat", tr.effective_order, rs_sp, rd_sp, rs_sp, rd_sp,
                    None, None, None, None, from_zone, to_zone, to_zone, "identity", bool(rule.inactive),
                )
            )
            continue

        # B) Dynamic PAT / Dynamic NAT
        if rule.source_mode == "dynamic":
            if rule.mapped_source_mode != "interface" and not rule.pat_pool:
                # Dynamic NAT without PAT -> dynamic-ip in PAN-OS still needs capacity/fallback check -> MANUAL_REQUIRED
                reason = f"Dynamic NAT without PAT '{rname}' requires manual capacity/fallback review before PAN-OS dynamic-ip."
                result.items.append(
                    PlannedItem(
                        item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                        source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                        planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_NAT_SEMANTICS",), reasons=(reason,),
                    )
                )
                result.decisions.append(
                    MigrationDecision(
                        decision_id=stable_id("dec", "pan-dynnat", iid), code="UNSUPPORTED_NAT_SEMANTICS",
                        severity="blocker", source_context=ctx, source_reference=rname, affected_items=(iid,),
                        reason=reason, required_action="Confirm PAN-OS dynamic-ip fallback behavior.",
                    )
                )
                continue

            paths = [
                (*base_path, "from", from_zone),
                (*base_path, "to", to_zone),
                (*base_path, "source", rs_name or "any"),
                (*base_path, "destination", rd_name or "any"),
                (*base_path, "service", "any"),
            ]
            if rule.mapped_source_mode == "interface" and dst_b is not None:
                paths.append((*base_path, "source-translation", "dynamic-ip-and-port", "interface-address", "interface", dst_b.target_interface))
            elif rule.pat_pool and ms_name:
                paths.append((*base_path, "source-translation", "dynamic-ip-and-port", "translated-address", ms_name))
            else:
                reason = f"Dynamic PAT '{rname}' missing mapped interface/address."
                result.items.append(
                    PlannedItem(
                        item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                        source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                        planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_NAT_SEMANTICS",), reasons=(reason,),
                    )
                )
                continue

            if rule.inactive:
                paths.append((*base_path, "disabled", "yes"))
            result.items.append(
                PlannedItem(
                    item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                    source_context=ctx, target_name=tname, target_vsys=options.target_vsys,
                    set_paths=tuple(paths), planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE, validation_status=ValidationStatus.VERIFIED,
                    dependencies=deps, source_order=tr.effective_order, metadata=(("nat_kind", "dynamic_ip_and_port"),),
                )
            )
            result.translation_index.append(
                TranslationIndexEntry(
                    iid, rname, "dynamic_ip_and_port", tr.effective_order, rs_sp, rd_sp, ms_sp, rd_sp,
                    None, None, None, None, from_zone, to_zone, to_zone, "outbound_snat", bool(rule.inactive),
                )
            )
            continue

        # C) Static NAT & Static PAT -> PAN-OS Destination Translation (Pre-NAT address, Post-NAT zone)
        is_obj_static = rule.syntax_family == "object" and rule.source_mode == "static"
        is_dst_static = rule.destination_mode == "static"
        if is_obj_static or is_dst_static:
            ext_sp = ms_sp if is_obj_static else md_sp
            real_sp = rs_sp if is_obj_static else rd_sp
            ext_ip = _single_ip_str(ext_sp)
            real_ip = _single_ip_str(real_sp)
            if not ext_ip or not real_ip:
                reason = f"Static NAT '{rname}' requires single IPv4 host mapping for PAN-OS destination-translation."
                result.items.append(
                    PlannedItem(
                        item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                        source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                        planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                        validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_NAT_SEMANTICS",), reasons=(reason,),
                    )
                )
                continue

            # For inbound DNAT in PAN-OS:
            # from = outside zone (dst_b for object static, src_b for manual destination static)
            # to = outside zone (pre-NAT destination zone! On PAN-OS, NAT rule 'to' zone is the pre-NAT destination zone)
            ext_zone = (dst_b.target_zone if is_obj_static and dst_b else src_b.target_zone if src_b else "any")
            real_zone = (src_b.target_zone if is_obj_static and src_b else dst_b.target_zone if dst_b else "any")

            has_svc = bool(rule.original_service or rule.translated_service or rule.service_protocol)
            proto_num: int | None = None
            real_pr: PortRange | None = None
            ext_pr: PortRange | None = None
            svc_target = "any"
            svc_deps: list[str] = list(deps)

            if has_svc:
                pstr = (rule.service_protocol or "tcp").lower()
                proto_num = 6 if pstr == "tcp" else 17 if pstr == "udp" else None
                real_proto, real_pr, r_err = _resolve_port(rule.original_service, services, ctx)
                ext_proto, ext_pr, e_err = _resolve_port(rule.translated_service, services, ctx)
                if (proto_num is None or r_err or e_err or real_pr is None or ext_pr is None
                        or real_pr.start != real_pr.end or ext_pr.start != ext_pr.end
                        or not 1 <= real_pr.start <= 65535 or not 1 <= ext_pr.start <= 65535
                        or real_proto not in {None, proto_num} or ext_proto not in {None, proto_num}):
                    reason = r_err or e_err or f"Static PAT '{rname}' service cannot be represented."
                    result.items.append(
                        PlannedItem(
                            item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                            source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                            planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                            validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_NAT_SEMANTICS",), reasons=(reason,),
                        )
                    )
                    continue
                # Create PAN-OS service object for pre-NAT external port
                svc_alloc = naming.allocate_inline(
                    source_context=ctx, prefix="nat_svc", canonical_value=f"{pstr}_{ext_pr.start}",
                    object_type="service", semantic_fingerprint=("service", (("port", str(ext_pr.start)), ("protocol", pstr))),
                )
                svc_id = stable_id("pan_svc", ctx, "nat_svc", svc_alloc.target_name)
                if not any(i.item_id == svc_id for i in result.items):
                    result.items.append(
                        PlannedItem(
                            item_id=svc_id, family="service", section="service", source_references=(rname,),
                            source_context=ctx, target_name=svc_alloc.target_name, target_vsys=options.target_vsys,
                            set_paths=(("service", svc_alloc.target_name, "protocol", pstr, "port", str(ext_pr.start)),),
                            canonical_fields=(("port", str(ext_pr.start)), ("protocol", pstr)),
                            planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                            validation_status=ValidationStatus.VERIFIED,
                        )
                    )
                svc_target = svc_alloc.target_name
                svc_deps.append(svc_id)

            # Ensure pre-NAT external address object exists
            ext_addr_alloc = naming.allocate_inline(
                source_context=ctx, prefix="nat_ext", canonical_value=f"host_{ext_ip}",
                object_type="address", semantic_fingerprint=("address", (("ip-netmask", f"{ext_ip}/32"),)),
            )
            ext_addr_id = stable_id("pan_addr", ctx, "nat_ext", ext_addr_alloc.target_name)
            if not any(i.item_id == ext_addr_id for i in result.items):
                result.items.append(
                    PlannedItem(
                        item_id=ext_addr_id, family="address", section="address", source_references=(rname,),
                        source_context=ctx, target_name=ext_addr_alloc.target_name, target_vsys=options.target_vsys,
                        set_paths=(("address", ext_addr_alloc.target_name, "ip-netmask", f"{ext_ip}/32"),),
                        canonical_fields=(("ip-netmask", f"{ext_ip}/32"),),
                        planning_status=PlanningStatus.SUPPORTED, target_action=TargetAction.CREATE,
                        validation_status=ValidationStatus.VERIFIED,
                    )
                )
            svc_deps.append(ext_addr_id)

            paths = [
                (*base_path, "from", ext_zone),
                (*base_path, "to", ext_zone),
                (*base_path, "source", "any" if is_obj_static else (rs_name or "any")),
                (*base_path, "destination", ext_addr_alloc.target_name),
                (*base_path, "service", svc_target),
                (*base_path, "destination-translation", "translated-address", real_ip),
            ]
            if has_svc and real_pr is not None:
                paths.append((*base_path, "destination-translation", "translated-port", str(real_pr.start)))
            if rule.inactive:
                paths.append((*base_path, "disabled", "yes"))

            result.items.append(
                PlannedItem(
                    item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                    source_context=ctx, target_name=tname, target_vsys=options.target_vsys,
                    set_paths=tuple(paths), planning_status=PlanningStatus.SUPPORTED,
                    target_action=TargetAction.CREATE, validation_status=ValidationStatus.VERIFIED,
                    dependencies=tuple(dict.fromkeys(svc_deps)), source_order=tr.effective_order,
                    metadata=(("nat_kind", "static_pat" if has_svc else "destination_translation"),),
                )
            )
            result.translation_index.append(
                TranslationIndexEntry(
                    item_id=iid,
                    rule_name=rname,
                    nat_kind="static_pat" if has_svc else "destination_translation",
                    nat_rule_order=tr.effective_order,
                    original_source=AddressSpace.any_v4() if is_obj_static else rs_sp,
                    original_destination=ext_sp,
                    translated_source=AddressSpace.any_v4() if is_obj_static else rs_sp,
                    translated_destination=real_sp,
                    original_service_proto=proto_num,
                    original_service_port=ext_pr,
                    translated_service_proto=proto_num,
                    translated_service_port=real_pr,
                    ingress_zone=ext_zone,
                    pre_nat_destination_zone=ext_zone,
                    post_nat_destination_zone=real_zone,
                    direction="inbound_dnat",
                    inactive=bool(rule.inactive),
                )
            )

    # Early exits are not evidence that a source NAT rule is irrelevant. Retain a
    # conservative unknown match for each unrepresented rule, including unknown order.
    indexed = {entry.item_id for entry in result.translation_index}
    present = {item.item_id for item in result.items}
    for iid, (rname, order, inactive) in index_rows.items():
        if iid in indexed:
            continue
        if iid not in present:
            result.items.append(PlannedItem(
                item_id=iid, family="nat_rule", section="nat-rule", source_references=(rname,),
                source_context=ctx, target_name=None, target_vsys=options.target_vsys,
                planning_status=PlanningStatus.MANUAL_REQUIRED, target_action=TargetAction.NONE,
                validation_status=ValidationStatus.BLOCKED, decision_codes=("UNSUPPORTED_NAT_SEMANTICS",),
                reasons=("Source NAT translation shape has no verified target representation.",),
            ))
        unknown = AddressSpace.unknown()
        result.translation_index.append(TranslationIndexEntry(
            iid, rname, "unsupported", order, unknown, unknown, unknown, unknown,
            None, None, None, None, "any", "any", "any", "identity", inactive, True,
        ))

    items_by_id = {it.item_id: it for it in result.items}
    sem_deps, conflicts = detect_pan_nat_conflicts(result.translation_index, items_by_id)
    if sem_deps or conflicts:
        cmap: dict[str, list[tuple[str, str]]] = {}
        for iid, code, rsn in conflicts:
            cmap.setdefault(iid, []).append((code, rsn))
        updated = []
        for it in result.items:
            new_sem = tuple(dict.fromkeys((*it.semantic_dependencies, *sem_deps.get(it.item_id, ()))))
            if it.item_id in cmap:
                it = replace(it, validation_status=ValidationStatus.CONFLICT, semantic_dependencies=new_sem, reasons=tuple(dict.fromkeys((*it.reasons, *(c[1] for c in cmap[it.item_id])))))
            elif new_sem != it.semantic_dependencies:
                it = replace(it, semantic_dependencies=new_sem)
            updated.append(it)
        result.items = updated

    return result
