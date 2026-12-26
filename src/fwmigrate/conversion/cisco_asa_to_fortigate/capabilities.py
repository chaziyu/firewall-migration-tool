"""Executable scoped capability provider for Cisco ASA -> FortiGate 7.4.6.

Real unit boundaries:
  - addresses: network objects & groups only
  - services: service objects & groups only
  - policies (atomic traffic unit): schedules, topology, routes, NAT, VPN,
    policies, and reconciliation reusing cached addresses & services.
"""

from __future__ import annotations

from typing import Any, Mapping

from ..asa_provider import clone_asa_object_result, coerce_options, finalize_asa_units, merge_asa_naming
from ..contracts import AssembledOutput, ConversionCapability, UnitContext, UnitResult
from .design.deterministic import finalize_deterministic_plan, sort_items_deterministically
from .design.safety_validation import resolve_safety_fixed_point
from .models import ASAFGMigrationPlan
from .options import ASAFGMigrationOptions
from .planning.naming import DeterministicNamingRegistry
from .planning.nat import plan_nat
from .planning.objects import plan_network_objects_and_groups
from .planning.policies import plan_policies
from .planning.reconciliation import reconcile_policies_with_nat_and_vpn
from .planning.routes import plan_routes
from .planning.schedules import plan_schedules
from .planning.services import plan_services_and_groups
from .planning.source_scope import resolve_source_scope
from .planning.topology import plan_topology
from .planning.vpn import plan_vpn
from .rendering.cli_writer import render_fortigate_cli
from .target.requirements import verify_offline_constraints
from .validation.ordering import assign_offline_rule_order, validate_ordering
from .validation.references import validate_references
from .validation.schema import validate_schema

FULL = frozenset({"full"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})


def _handle_addresses(ctx: UnitContext) -> UnitResult:
    opts = coerce_options(ASAFGMigrationOptions, ctx.target_settings, ctx.mappings)
    scoped, scope, scope_decs = resolve_source_scope(ctx.config, ctx.derived, opts)
    if scoped is None or scope.blocked:
        return UnitResult(
            family="addresses",
            payload={"blocked": True, "scope": scope, "decisions": tuple(scope_decs), "result": None, "naming": None},
            report_fragment={"item_count": 0, "blocked": True},
        )
    naming = DeterministicNamingRegistry(opts.target_vdom, rename_on_conflict=opts.rename_on_conflict)
    objs = plan_network_objects_and_groups(scoped, naming, opts.target_vdom)
    return UnitResult(
        family="addresses",
        payload={
            "blocked": False,
            "scope": scope,
            "decisions": tuple(scope_decs),
            "result": objs,
            "naming": naming,
            "items": tuple(objs.items),
            "object_decisions": tuple(objs.decisions),
        },
        report_fragment={"item_count": len(objs.items)},
    )


def _handle_services(ctx: UnitContext) -> UnitResult:
    opts = coerce_options(ASAFGMigrationOptions, ctx.target_settings, ctx.mappings)
    scoped, scope, scope_decs = resolve_source_scope(ctx.config, ctx.derived, opts)
    if scoped is None or scope.blocked:
        return UnitResult(
            family="services",
            payload={"blocked": True, "scope": scope, "decisions": tuple(scope_decs), "result": None, "naming": None},
            report_fragment={"item_count": 0, "blocked": True},
        )
    naming = DeterministicNamingRegistry(opts.target_vdom, rename_on_conflict=opts.rename_on_conflict)
    svcs = plan_services_and_groups(scoped, naming, opts.target_vdom)
    return UnitResult(
        family="services",
        payload={
            "blocked": False,
            "scope": scope,
            "decisions": tuple(scope_decs),
            "result": svcs,
            "naming": naming,
            "items": tuple(svcs.items),
            "service_decisions": tuple(svcs.decisions),
        },
        report_fragment={"item_count": len(svcs.items)},
    )


def _handle_traffic(ctx: UnitContext) -> UnitResult:
    opts = coerce_options(ASAFGMigrationOptions, ctx.target_settings, ctx.mappings)
    scoped, scope, scope_decs = resolve_source_scope(ctx.config, ctx.derived, opts)
    if scoped is None or scope.blocked:
        return UnitResult(
            family="policies",
            payload={"blocked": True, "scope": scope, "decisions": tuple(scope_decs), "items": ()},
            report_fragment={"item_count": 0, "blocked": True},
        )
    addr_payload = ctx.dependency_results["addresses"].payload if "addresses" in ctx.dependency_results else {}
    svc_payload = ctx.dependency_results["services"].payload if "services" in ctx.dependency_results else {}
    objs = clone_asa_object_result(addr_payload.get("result"))
    svcs = clone_asa_object_result(svc_payload.get("result"))

    naming = DeterministicNamingRegistry(opts.target_vdom, rename_on_conflict=opts.rename_on_conflict)
    merge_asa_naming(naming, addr_payload.get("naming"), svc_payload.get("naming"))
    if objs is None:
        objs = plan_network_objects_and_groups(scoped, naming, opts.target_vdom)
    if svcs is None:
        svcs = plan_services_and_groups(scoped, naming, opts.target_vdom)

    base_obj_ids = {i.item_id for i in addr_payload.get("items", ())}
    base_svc_ids = {i.item_id for i in svc_payload.get("items", ())}

    scheds = plan_schedules(scoped, naming, opts)
    topo = plan_topology(scoped, naming, opts)
    routes = plan_routes(scoped, ctx.derived, topo, opts)
    nat = plan_nat(scoped, ctx.derived, naming, objs, svcs, topo, opts)
    vpn = plan_vpn(scoped, ctx.derived, naming, objs, svcs, topo, routes, opts)
    pols = plan_policies(
        scoped,
        naming,
        objs,
        svcs,
        scheds,
        topo,
        routes,
        opts,
        nat_divert_info=tuple(nat.nat_divert_info),
        vpn_spaces=tuple(vpn.vpn_spaces),
    )
    rec = reconcile_policies_with_nat_and_vpn(
        policies=pols,
        nat=nat,
        routes=routes,
        topology=topo,
        vpn_spaces=tuple(vpn.vpn_spaces),
        vpn_item_ids_by_space=tuple(vpn.vpn_item_ids_by_space),
        options=opts,
    )
    pol_decisions = tuple(d for d in pols.decisions if d.decision_id not in rec.cleared_decision_ids)
    extra_objs = tuple(i for i in objs.items if i.item_id not in base_obj_ids)
    extra_svcs = tuple(i for i in svcs.items if i.item_id not in base_svc_ids)
    items = (
        *extra_objs,
        *extra_svcs,
        *topo.items,
        *scheds.items,
        *routes.items,
        *nat.items,
        *vpn.items,
        *rec.policy_items,
    )
    decisions = (
        *topo.decisions,
        *scheds.decisions,
        *routes.decisions,
        *nat.decisions,
        *vpn.decisions,
        *pol_decisions,
        *rec.decisions,
    )
    return UnitResult(
        family="policies",
        payload={
            "blocked": False,
            "scope": scope,
            "decisions": tuple(scope_decs),
            "traffic_decisions": decisions,
            "items": items,
            "object_mapping": naming.mapping_pairs(),
            "egress_proofs": tuple(rec.recomputed_egress_proofs or pols.egress_proofs),
            "nat_precedence": tuple(nat.precedence_table),
            "reconciliation_notes": tuple(rec.notes),
            "has_nat_rules": bool(scoped.nat_rules),
        },
        report_fragment={"item_count": len(items)},
    )


CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability(
        "addresses",
        "network_objects",
        "ASA network objects and groups",
        handler=_handle_addresses,
        cache_boundary="family",
        scopes=FULL_ADDR,
        global_mapping_keys=("source_context", "target_vdom", "rename_on_conflict"),
        display_name="Network Objects",
    ),
    ConversionCapability(
        "services",
        "service_objects",
        "ASA service objects and groups",
        handler=_handle_services,
        cache_boundary="family",
        scopes=FULL_SVC,
        global_mapping_keys=("source_context", "target_vdom", "rename_on_conflict"),
        display_name="Service Objects",
    ),
    ConversionCapability(
        "policies",
        "access_lists",
        "ASA schedules, topology, routes, NAT, VPN, and ordered ACL policies",
        handler=_handle_traffic,
        required_mappings=("interface_mapping", "zone_mapping", "egress_overrides", "allow_management_allowaccess"),
        dependencies=("addresses", "services"),
        cache_boundary="atomic_group",
        scopes=FULL,
        global_mapping_keys=("source_context", "target_vdom", "vdom_mode", "rename_on_conflict", "central_nat_enabled", "enable_central_nat"),
        display_name="Topology, NAT & Policies",
    ),
)


class CiscoASAToFortiGateProvider:
    pair_id = "cisco_asa_to_fortigate"
    source_vendor = "cisco_asa"
    target_vendor = "fortigate"
    target_version = "7.4.6"
    converter_version = "3"

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return CAPABILITIES

    def finalize(
        self,
        unit_results: Mapping[str, UnitResult],
        *,
        analysis: Any,
        source_digest: str,
        scope: str,
        target_settings: Mapping[str, Any],
        mappings: Mapping[str, Any],
        selected_keys: frozenset[str] | None,
    ) -> AssembledOutput:
        config = getattr(analysis, "config", analysis)
        opts = coerce_options(ASAFGMigrationOptions, target_settings, mappings)
        addr_p = unit_results["addresses"].payload if "addresses" in unit_results else {}
        svc_p = unit_results["services"].payload if "services" in unit_results else {}
        traf_p = unit_results["policies"].payload if "policies" in unit_results else {}

        scope_obj = traf_p.get("scope") or addr_p.get("scope") or svc_p.get("scope")
        requires_central_nat = scope == "full" and bool(traf_p.get("has_nat_rules"))
        req_check = verify_offline_constraints(opts, requires_central_nat=requires_central_nat)
        scope_decs = traf_p.get("decisions") or addr_p.get("decisions") or svc_p.get("decisions") or ()

        if scope_obj is None or scope_obj.blocked:
            plan = ASAFGMigrationPlan(
                target_vdom=opts.target_vdom,
                vdom_mode=opts.vdom_mode,
                scope=scope_obj,
                items=(),
                decisions=(*scope_decs, *req_check.decisions),
                findings=tuple(dict.fromkeys((*(scope_obj.issues if scope_obj else ()), *req_check.blockers))),
                target_requirements=req_check.to_dict(),
                deployment_ready=False,
                deployment_blockers=tuple(dict.fromkeys((*(scope_obj.issues if scope_obj else ()), *req_check.blockers))),
            )
        else:
            all_items = (
                *addr_p.get("items", ()),
                *svc_p.get("items", ()),
                *traf_p.get("items", ()),
            )
            raw_items = sort_items_deterministically(all_items)
            if scope == "full":
                raw_items = assign_offline_rule_order(raw_items)
            raw_decs = (
                *scope_decs,
                *req_check.decisions,
                *addr_p.get("object_decisions", ()),
                *svc_p.get("service_decisions", ()),
                *traf_p.get("traffic_decisions", ()),
            )
            safe_items, final_decs = resolve_safety_fixed_point(raw_items, raw_decs)
            dedup_decs = tuple({d.decision_id: d for d in final_decs}.values())

            findings: list[str] = list(scope_obj.issues)
            findings.extend(req_check.blockers)
            if getattr(config, "parse_errors", None):
                findings.append(f"Source ASA config has {len(config.parse_errors)} parse error(s); verify completeness.")

            obj_map = traf_p.get("object_mapping")
            if obj_map is None:
                merged_naming = DeterministicNamingRegistry(opts.target_vdom, rename_on_conflict=opts.rename_on_conflict)
                merge_asa_naming(merged_naming, addr_p.get("naming"), svc_p.get("naming"))
                obj_map = merged_naming.mapping_pairs()

            plan = ASAFGMigrationPlan(
                target_vdom=opts.target_vdom,
                vdom_mode=opts.vdom_mode,
                scope=scope_obj,
                items=safe_items,
                decisions=dedup_decs,
                findings=tuple(dict.fromkeys(findings)),
                object_mapping=obj_map,
                egress_proofs=traf_p.get("egress_proofs", ()),
                nat_precedence=traf_p.get("nat_precedence", ()),
                reconciliation_notes=traf_p.get("reconciliation_notes", ()),
                target_requirements=req_check.to_dict(),
                deployment_ready=False,
                deployment_blockers=tuple(dict.fromkeys(req_check.blockers)),
            )

        return finalize_asa_units(
            unit_results,
            scope=scope,
            target_settings=target_settings,
            mappings=mappings,
            selected_keys=selected_keys,
            plan=plan,
            finalize_fn=finalize_deterministic_plan,
            validate_schema_fn=validate_schema,
            validate_refs_fn=validate_references,
            validate_order_fn=validate_ordering,
            render_fn=render_fortigate_cli,
            target_scope_attr="target_vdom",
        )


__all__ = ["CAPABILITIES", "CiscoASAToFortiGateProvider"]
