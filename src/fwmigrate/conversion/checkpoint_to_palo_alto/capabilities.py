"""Executable scoped capability provider for Check Point -> PAN-OS 11.1."""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Mapping

from ..checkpoint_ordered_layers import LayerProofError, bind_ipv4_wildcard, flatten_ordered_layers
from ..checkpoint_provider import (
    clone_cp_naming,
    clone_cp_object_bundle,
    finalize_checkpoint_units,
    resolve_cp_scope,
)
from ..contracts import AssembledOutput, ConversionCapability, UnitContext, UnitResult
from .models import CPPANFinding, CPPANMigrationPlan, CPPANPlanItem
from .options import CPPANMigrationOptions
from .plan_dependencies import validate_plan
from .planning.naming import DeterministicNamingRegistry, item_key
from .planning.nat import plan_nat
from .planning.objects import plan_objects
from .planning.policies import plan_policies
from .planning.services import plan_services
from .planning.topology import plan_topology
from .rendering.panos import PANSetRenderer
from .requirements import build_mapping_requirements, topology_mapping_requirements

FULL = frozenset({"full"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})


def _handle_addresses(ctx: UnitContext) -> UnitResult:
    parsed, decisions, scoped, scope_finding = resolve_cp_scope(
        ctx, options_type=CPPANMigrationOptions, finding_type=CPPANFinding, req_builder=build_mapping_requirements,
    )
    if scoped is None:
        return UnitResult(
            family="addresses",
            payload={"blocked": True, "options": parsed, "decisions": decisions, "scope_finding": scope_finding, "items": ()},
            report_fragment={"item_count": 0, "blocked": True},
        )
    naming = DeterministicNamingRegistry()
    objects = plan_objects(scoped, naming, parsed.target_vsys)
    return UnitResult(
        family="addresses",
        payload={
            "blocked": False,
            "options": parsed,
            "scope_label": scoped.scope_label,
            "decisions": decisions,
            "objects": objects,
            "naming": naming,
            "items": tuple(objects.items),
        },
        report_fragment={"item_count": len(objects.items)},
    )


def _handle_services(ctx: UnitContext) -> UnitResult:
    parsed, decisions, scoped, scope_finding = resolve_cp_scope(
        ctx, options_type=CPPANMigrationOptions, finding_type=CPPANFinding, req_builder=build_mapping_requirements,
    )
    if scoped is None:
        return UnitResult(
            family="services",
            payload={"blocked": True, "options": parsed, "decisions": decisions, "scope_finding": scope_finding, "items": ()},
            report_fragment={"item_count": 0, "blocked": True},
        )
    naming = DeterministicNamingRegistry()
    services = plan_services(scoped, naming, parsed.target_vsys)
    return UnitResult(
        family="services",
        payload={
            "blocked": False,
            "options": parsed,
            "scope_label": scoped.scope_label,
            "decisions": decisions,
            "services": services,
            "naming": naming,
            "items": tuple(services.items),
        },
        report_fragment={"item_count": len(services.items)},
    )


def _handle_traffic(ctx: UnitContext) -> UnitResult:
    parsed, decisions, scoped, scope_finding = resolve_cp_scope(
        ctx, options_type=CPPANMigrationOptions, finding_type=CPPANFinding, req_builder=build_mapping_requirements,
    )
    if scoped is None:
        return UnitResult(
            family="policies",
            payload={"blocked": True, "options": parsed, "decisions": decisions, "scope_finding": scope_finding, "items": ()},
            report_fragment={"item_count": 0, "blocked": True},
        )
    addr_p = ctx.dependency_results["addresses"].payload if "addresses" in ctx.dependency_results else {}
    svc_p = ctx.dependency_results["services"].payload if "services" in ctx.dependency_results else {}
    naming = clone_cp_naming(DeterministicNamingRegistry, addr_p.get("naming"), svc_p.get("naming"))
    objects = clone_cp_object_bundle(addr_p.get("objects")) or plan_objects(scoped, naming, parsed.target_vsys)
    services = clone_cp_object_bundle(svc_p.get("services")) or plan_services(scoped, naming, parsed.target_vsys)

    topology = plan_topology(scoped, naming, parsed)
    topo_decisions = topology_mapping_requirements(scoped, parsed, topology) if topology else ()

    generated_items: list[CPPANPlanItem] = []
    policy_scope = scoped
    flattened = False
    if (len(scoped.access_layers) > 1 or scoped.inline_links) and not scoped.traffic_blockers:
        try:
            effective = flatten_ordered_layers(scoped, objects, services)
            uid = "cp-generated-layer-ipv4-wildcard"
            if uid in objects.by_uid:
                raise LayerProofError("LAYER_GENERATED_WILDCARD_IDENTITY_CONFLICT")
            key = item_key(scoped.scope_label, "generated_layer_address", uid)
            name = naming.allocate("address", uid, "cp-layer-ipv4-any", fallback="addr")
            wildcard = CPPANPlanItem(
                key=key, family="address", section="address",
                source_scope=scoped.scope_label, source_name="Generated IPv4 wildcard",
                target_name=name, target_vsys=parsed.target_vsys,
                settings=(("ip-netmask", "0.0.0.0/0"),),
                set_paths=(("address", name, "ip-netmask", "0.0.0.0/0"),),
                source_path="ordered-layers/ipv4-domain", source_kind="CPOrderedLayerAddress",
            )
            bind_ipv4_wildcard(effective, uid)
            objects.items.append(wildcard)
            objects.by_uid[uid] = wildcard
            generated_items.append(wildcard)
            policy_scope = replace(scoped, access_rules=effective)
            flattened = True
        except LayerProofError as exc:
            scoped = replace(scoped, traffic_blockers=(*scoped.traffic_blockers, str(exc)))
            policy_scope = scoped

    base_obj_keys = {i.key for i in objects.items}
    base_svc_keys = {i.key for i in services.items}
    policies = plan_policies(policy_scope, naming, objects, services, parsed.target_vsys)
    if flattened:
        policies = [
            replace(
                row,
                source_kind="CPOrderedLayerBranch",
                set_paths=(
                    *row.set_paths,
                    ("security-rule", row.target_name, "log-start", "no"),
                    ("security-rule", row.target_name, "log-end", "no"),
                ) if not row.blockers else row.set_paths,
            )
            for row in policies
        ]
    nat_items = plan_nat(scoped, naming, objects, parsed.target_vsys)

    active_nat = [row for row in nat_items if row.family in {"nat", "vip"}]
    if any(row.blockers for row in active_nat):
        nat_items = [
            replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "NAT_RULEBASE_EQUIVALENCE_UNVERIFIED"))))
            if row.family in {"nat", "vip", "ip_pool"} else row
            for row in nat_items
        ]
    nat_keys = tuple(row.key for row in active_nat)
    policies = [
        replace(row, dependencies=tuple(dict.fromkeys((*row.dependencies, *nat_keys))))
        if row.family == "policy" else row
        for row in policies
    ]

    if not scoped.traffic_blockers:
        cleanup_key = item_key(scoped.scope_label, "policy", "verified-drop-cleanup")
        cleanup = CPPANPlanItem(
            cleanup_key, "policy", "security-rule", scoped.scope_label,
            "Verified implicit Drop cleanup", "intrazone-default", parsed.target_vsys,
            set_paths=(
                ("rulebase", "default-security-rules", "rules", "intrazone-default", "action", "drop"),
                ("rulebase", "default-security-rules", "rules", "interzone-default", "action", "drop"),
            ),
            dependencies=nat_keys, source_order=-1, source_path="access-layer/implicit-cleanup",
            source_kind="CPAccessLayerCleanup",
        )
        policies = [
            cleanup,
            *(replace(row, dependencies=tuple(dict.fromkeys((*row.dependencies, cleanup_key))))
              if row.family == "policy" else row for row in policies),
        ]

    findings: list[CPPANFinding] = [
        CPPANFinding(
            code="OFFLINE_PANOS_SET_ONLY",
            severity="info",
            message="PAN-OS 11.1 .set commands are exported for offline review; load and commit manually.",
            blocking=False,
        )
    ]
    if flattened:
        findings.append(CPPANFinding(
            "ORDERED_LAYER_FLATTENED", "info",
            f"{len(scoped.access_layers)} ordered and {len(scoped.inline_links)} inline layers compiled into {len(policies)} flat policy entries. "
            "Layer match/cleanup behavior is preserved within the restricted model; validate device behavior.",
            blocking=False,
        ))
    if scoped.traffic_blockers:
        findings.append(CPPANFinding("EFFECTIVE_TRAFFIC_SCOPE_BLOCKED", "error", "; ".join(scoped.traffic_blockers), blocking=True))
    if scoped.excluded_rules:
        findings.append(CPPANFinding("GATEWAY_RULES_EXCLUDED", "info", f"{scoped.excluded_rules} rules verified not applicable to the selected gateway.", blocking=False))

    extra_objs = tuple(i for i in objects.items if i.key not in base_obj_keys)
    extra_svcs = tuple(i for i in services.items if i.key not in base_svc_keys)
    items = (*topology.items, *generated_items, *extra_objs, *extra_svcs, *nat_items, *policies)
    return UnitResult(
        family="policies",
        payload={
            "blocked": False,
            "options": parsed,
            "scope_label": scoped.scope_label,
            "decisions": (*decisions, *topo_decisions),
            "items": items,
            "findings": tuple(findings),
        },
        report_fragment={"item_count": len(items)},
    )


CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability(
        "addresses", "network_objects", "Check Point hosts, networks, ranges and groups",
        handler=_handle_addresses, cache_boundary="family", scopes=FULL_ADDR,
        global_mapping_keys=("source_domain", "domain", "policy_package", "target_vsys", "gateway", "source_gateway", "gaia_gateway"),
        display_name="Network Objects",
    ),
    ConversionCapability(
        "services", "service_objects", "Check Point TCP/UDP/ICMP services and groups",
        handler=_handle_services, cache_boundary="family", scopes=FULL_SVC,
        global_mapping_keys=("source_domain", "domain", "policy_package", "target_vsys", "gateway", "source_gateway", "gaia_gateway"),
        display_name="Service Objects",
    ),
    ConversionCapability(
        "policies", "access_layers", "Ordered Check Point topology, access layer rules and NAT",
        handler=_handle_traffic,
        required_mappings=("policy_package", "access_layer", "target_vsys", "interface_mapping", "zone_mapping"),
        dependencies=("addresses", "services"),
        cache_boundary="atomic_group",
        scopes=FULL,
        global_mapping_keys=("source_domain", "domain", "policy_package", "access_layer", "target_vsys", "virtual_router", "gateway", "source_gateway", "gaia_gateway"),
        display_name="Access Policies & NAT",
    ),
)


class CheckPointToPaloAltoProvider:
    pair_id = "checkpoint_to_palo_alto"
    source_vendor = "checkpoint"
    target_vendor = "palo_alto"
    target_version = "11.1"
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
        derived = getattr(analysis, "derived", None)
        addr_p = unit_results["addresses"].payload if "addresses" in unit_results else {}
        svc_p = unit_results["services"].payload if "services" in unit_results else {}
        traf_p = unit_results["policies"].payload if "policies" in unit_results else {}
        primary = traf_p or addr_p or svc_p
        parsed = primary.get("options") or CPPANMigrationOptions(**{**dict(target_settings), **dict(mappings)})
        decisions = primary.get("decisions") or ()

        if primary.get("blocked"):
            sf = primary.get("scope_finding")
            plan = CPPANMigrationPlan(parsed.source_domain, parsed.to_dict(), (), decisions, (sf,) if sf else ())
        else:
            rows = [*addr_p.get("items", ()), *svc_p.get("items", ()), *traf_p.get("items", ())]
            findings = list(traf_p.get("findings", ()))
            if any(not diag.complete for diag in getattr(derived, "collection_incomplete", ()) or ()):
                rows = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_COLLECTION_INCOMPLETE")))) for row in rows]
                findings.append(CPPANFinding(
                    "SOURCE_COLLECTION_INCOMPLETE", "error",
                    "Incomplete Check Point collection evidence must be resolved before generation.", blocking=True,
                ))
            plan = CPPANMigrationPlan(
                primary.get("scope_label", parsed.source_domain),
                parsed.to_dict(),
                tuple(rows),
                decisions,
                tuple(findings),
            )

        return finalize_checkpoint_units(
            unit_results,
            plan=plan,
            options=parsed,
            scope=scope,
            selected_keys=selected_keys,
            validate_plan_fn=validate_plan,
            renderer_cls=PANSetRenderer,
        )


__all__ = ["CAPABILITIES", "CheckPointToPaloAltoProvider"]
