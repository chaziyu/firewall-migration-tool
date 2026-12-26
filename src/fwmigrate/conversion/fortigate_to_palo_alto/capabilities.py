"""Executable capability handlers for FortiGate -> PAN-OS 11.1.

Each capability invokes its pair-native planning function directly and stores
typed native output in UnitResult.payload for L3 unit caching. No call to
run_migration_pipeline(), deterministic drafts, or approval documents occurs.
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any, Mapping

from ..contracts import (
    AssembledOutput,
    ConversionCapability,
    ConversionDiagnostic,
    ConversionItem,
    ConversionItemStatus,
    ConversionMappingField,
    ConversionStatus,
    UnitContext,
    UnitResult,
)
from .decisions import (
    PANDecisionMode,
    PANDecisionReviewState,
    PANMigrationDecisionSet,
    build_decision_set,
)
from .models import PANMigrationPlan
from .options import PANMigrationOptions
from .plan_dependencies import build_plan_dependency_index, expand_plan_dependents, item_key, policy_order_predecessors
from .planning.addresses import plan_addresses
from .planning.dhcp import plan_dhcp
from .planning.interfaces import plan_interfaces
from .planning.management_profiles import plan_management_profiles
from .planning.naming import allocate_plan_names
from .planning.nat import plan_nat
from .planning.policies import plan_policies
from .planning.routing import plan_routes
from .planning.schedules import plan_schedules
from .planning.services import plan_services
from .planning.topology import plan_topology
from .planning.vpn import plan_vpn_crypto, plan_vpn_structure
from .recommendations.support_guidance import build_support_guidance
from .rendering.renderer import PANSetRenderer
from .requirements import build_mapping_requirements
from .target.plan_validation import PANRenderDisposition, _items, assess_target_plan, validate_target_plan
from .target.profile import bind_vip_external_zones
from .target.validation import validate_against_target

FULL = frozenset({"full"})
FULL_OBJ = frozenset({"full", "objects"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})


def _options_from_ctx(ctx: UnitContext) -> tuple[PANMigrationOptions, PANMigrationDecisionSet]:
    settings = dict(ctx.target_settings)
    settings["planning_scope"] = ctx.scope
    service_names = dict(settings.pop("service_names", {}))
    if isinstance(ctx.mappings.get("service_names"), dict):
        service_names.update(ctx.mappings["service_names"])
    # Build decision options directly from explicit mappings without running full pipeline.
    if ctx.mappings:
        requirements = build_mapping_requirements(
            ctx.config, ctx.derived, include_configuration=False, planning_scope=ctx.scope,
        )
        base = build_decision_set(ctx.config, ctx.derived, requirements)
        updated = []
        for item in base.decisions:
            if item.key in ctx.mappings:
                raw = ctx.mappings[item.key]
                if raw is None or (isinstance(raw, str) and not raw.strip()):
                    updated.append(replace(item, value=None, review_state=PANDecisionReviewState.PENDING))
                else:
                    val = raw.strip() if isinstance(raw, str) else str(raw)
                    updated.append(replace(
                        item, value=val, review_state=PANDecisionReviewState.CONFIRMED,
                        evidence_source="ENGINEER", evidence_type="EXPLICIT_MAPPING",
                        evidence_value=val, target_object=val,
                    ))
            else:
                updated.append(item)
        decisions = PANMigrationDecisionSet(tuple(updated))
        opts = replace(decisions.to_options(), service_names=service_names, conversion_settings=settings)
        return opts, decisions
    opts = PANMigrationOptions(service_names=service_names, conversion_settings=settings)
    return opts, PANMigrationDecisionSet(())


def _handle_addresses(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    addresses, groups, issues = plan_addresses(
        ctx.config, options, ctx.derived, include_vips=(ctx.scope == "full"),
    )
    return UnitResult(
        family="addresses",
        payload={"addresses": addresses, "address_groups": groups, "issues": issues},
        report_fragment={"address_count": len(addresses), "address_group_count": len(groups)},
    )


def _handle_services(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    services, groups = plan_services(ctx.derived, options, ctx.config)
    return UnitResult(
        family="services",
        payload={"services": services, "service_groups": groups, "issues": ()},
        report_fragment={"service_count": len(services), "service_group_count": len(groups)},
    )


def _handle_schedules(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    schedules = plan_schedules(ctx.config, options)
    return UnitResult(
        family="schedules",
        payload={"schedules": schedules, "issues": ()},
        report_fragment={"schedule_count": len(schedules)},
    )


def _handle_topology(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    interfaces = plan_interfaces(ctx.config, options)
    mgmt_profiles = plan_management_profiles(ctx.config, options)
    reqs = build_mapping_requirements(ctx.config, ctx.derived, include_configuration=(ctx.scope == "full"), planning_scope=ctx.scope)
    zones = plan_topology(ctx.config, ctx.derived, options, reqs["required_zone_keys"], include_configuration=(ctx.scope == "full"))
    return UnitResult(
        family="topology",
        payload={
            "interfaces": tuple(interfaces),
            "zones": tuple(zones),
            "management_profiles": tuple(mgmt_profiles),
            "target_zone_references": (),
            "issues": (),
        },
        report_fragment={"interface_count": len(interfaces), "zone_count": len(zones)},
    )


def _handle_routing(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    routes = plan_routes(ctx.config, options, ctx.derived)
    return UnitResult(
        family="routing",
        payload={"static_routes": routes, "issues": ()},
        report_fragment={"route_count": len(routes)},
    )


def _handle_nat(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    source_inventory = getattr(getattr(ctx.analysis, "extracted", None), "source_objects", None)
    nat_rules = plan_nat(
        ctx.config, ctx.derived, options, source_inventory=source_inventory,
    )
    return UnitResult(
        family="nat",
        payload={"nat_rules": nat_rules, "issues": ()},
        report_fragment={"nat_rule_count": len(nat_rules)},
    )


def _handle_policies(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    rules = plan_policies(ctx.config, options, ctx.derived)
    return UnitResult(
        family="policies",
        payload={"security_rules": rules, "issues": ()},
        report_fragment={"security_rule_count": len(rules)},
    )


def _handle_vpn(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    ike_crypto, ipsec_crypto = plan_vpn_crypto(ctx.config, options, ctx.derived)
    ike_gw, ipsec_tunnels = plan_vpn_structure(ctx.config, options)
    return UnitResult(
        family="vpn",
        payload={
            "ike_crypto_profiles": ike_crypto,
            "ipsec_crypto_profiles": ipsec_crypto,
            "ike_gateways": ike_gw,
            "ipsec_tunnels": ipsec_tunnels,
            "issues": (),
        },
        report_fragment={"ike_gateway_count": len(ike_gw), "ipsec_tunnel_count": len(ipsec_tunnels)},
    )


def _handle_dhcp(ctx: UnitContext) -> UnitResult:
    options, _ = _options_from_ctx(ctx)
    servers = plan_dhcp(ctx.config, options, ctx.derived)
    return UnitResult(
        family="dhcp",
        payload={"dhcp_servers": tuple(servers), "issues": ()},
        report_fragment={"dhcp_server_count": len(servers)},
    )


def _family_for_kind(kind: str) -> str:
    k = (kind or "").casefold()
    if "address" in k:
        return "addresses"
    if "service" in k:
        return "services"
    if "schedule" in k:
        return "schedules"
    if "interface" in k or "zone" in k or "management_profile" in k:
        return "topology"
    if "route" in k:
        return "routing"
    if "vip" in k or "ippool" in k or "nat" in k or "snat" in k:
        return "nat"
    if "policy" in k:
        return "policies"
    if "vpn" in k or "ike" in k or "ipsec" in k:
        return "vpn"
    if "dhcp" in k:
        return "dhcp"
    return "general"


def _fg_mapping_matcher(
    *,
    source_kinds: frozenset[str] = frozenset(),
    target_fields: frozenset[str] = frozenset(),
    exact_keys: frozenset[str] = frozenset(),
):
    """Explicit matcher for FortiGate decision keys (JSON arrays) and named keys."""
    def _match(key: str) -> bool:
        if key in exact_keys:
            return True
        if key.startswith("["):
            try:
                parsed = json.loads(key)
            except (TypeError, ValueError):
                return False
            if isinstance(parsed, list) and len(parsed) == 4:
                _, src_kind, _, tgt_field = parsed
                return (not source_kinds or src_kind in source_kinds) and (not target_fields or tgt_field in target_fields)
        return False
    return _match


def _fg_addr_scope_identity(scope: str) -> str:
    return "with_vips" if scope == "full" else "no_vips"


CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability(
        family="addresses",
        display_name="Addresses & Address Groups",
        source_selector="addresses",
        eligibility="IPv4/IPv6 subnet, range, FQDN addresses and groups",
        handler=_handle_addresses,
        required_mappings=(),
        dependencies=(),
        cache_boundary="family",
        scopes=FULL_ADDR,
        scope_identity_fn=_fg_addr_scope_identity,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"vdom"}),
            target_fields=frozenset({"vsys", "target_vsys"}),
        ),
    ),
    ConversionCapability(
        family="services",
        display_name="Services & Service Groups",
        source_selector="services",
        eligibility="TCP/UDP/ICMP/SCTP custom services and groups",
        handler=_handle_services,
        required_mappings=("service_names",),
        dependencies=(),
        cache_boundary="family",
        scopes=FULL_SVC,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"vdom"}),
            target_fields=frozenset({"vsys", "target_vsys"}),
            exact_keys=frozenset({"service_names"}),
        ),
    ),
    ConversionCapability(
        family="schedules",
        display_name="Schedules",
        source_selector="schedules",
        eligibility="One-time and recurring schedules",
        handler=_handle_schedules,
        required_mappings=(),
        dependencies=(),
        cache_boundary="family",
        scopes=FULL_OBJ,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"vdom"}),
            target_fields=frozenset({"vsys", "target_vsys"}),
        ),
    ),
    ConversionCapability(
        family="topology",
        display_name="Interfaces, Zones & Mgmt Profiles",
        source_selector="interfaces",
        eligibility="Interfaces and zones mapped to explicit PAN-OS targets",
        handler=_handle_topology,
        required_mappings=("target_interface", "target_zone"),
        global_mapping_keys=("target_vsys", "virtual_router"),
        dependencies=(),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "zone", "vdom"}),
            target_fields=frozenset({"target_interface", "target_zone", "target_vsys", "virtual_router", "parent_interface", "vlan_id", "management_profile"}),
        ),
    ),
    ConversionCapability(
        family="routing",
        display_name="Static Routes",
        source_selector="static_routes",
        eligibility="Static routes referencing mapped interfaces and virtual router",
        handler=_handle_routing,
        required_mappings=("virtual_router",),
        global_mapping_keys=("virtual_router",),
        dependencies=("topology",),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "vdom"}),
            target_fields=frozenset({"virtual_router", "target_interface"}),
        ),
    ),
    ConversionCapability(
        family="nat",
        display_name="NAT / VIP / IP Pools",
        source_selector="vips",
        eligibility="DNAT VIPs, Central SNAT, and IP pools preserving precedence",
        handler=_handle_nat,
        required_mappings=("target_zone", "external_zone"),
        dependencies=("addresses", "services", "topology"),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "zone", "vdom"}),
            target_fields=frozenset({"target_interface", "target_zone", "external_zone", "target_vsys"}),
        ),
    ),
    ConversionCapability(
        family="policies",
        display_name="Security Policies",
        source_selector="policies",
        eligibility="Ordered IPv4/IPv6 firewall policies within mapped scope",
        handler=_handle_policies,
        required_mappings=("target_zone", "target_vsys"),
        dependencies=("addresses", "services", "schedules", "topology", "nat"),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "zone", "vdom"}),
            target_fields=frozenset({"target_zone", "target_vsys", "target_interface"}),
        ),
    ),
    ConversionCapability(
        family="vpn",
        display_name="IPsec VPN",
        source_selector="phase1_interfaces",
        eligibility="Supported route-based IPsec phase1/phase2 tunnels",
        handler=_handle_vpn,
        required_mappings=("target_interface", "target_zone"),
        dependencies=("topology", "routing"),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "zone", "vdom"}),
            target_fields=frozenset({"target_interface", "target_zone", "virtual_router", "target_vsys"}),
        ),
    ),
    ConversionCapability(
        family="dhcp",
        display_name="DHCP Servers",
        source_selector="dhcp_servers",
        eligibility="Supported DHCP servers on mapped interfaces",
        handler=_handle_dhcp,
        required_mappings=("target_interface",),
        dependencies=("topology",),
        cache_boundary="family",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "vdom"}),
            target_fields=frozenset({"target_interface", "target_vsys"}),
        ),
    ),
)


class FortiGateToPaloAltoProvider:
    pair_id = "fortigate_to_palo_alto"
    source_vendor = "fortigate"
    target_vendor = "palo_alto"
    target_version = "11.1"
    converter_version = "2"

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
        config = analysis.extracted.config
        derived = analysis.derived

        def _part(family: str, key: str, default=()):
            res = unit_results.get(family)
            if res is None or not isinstance(res.payload, dict):
                return default
            return res.payload.get(key, default)

        all_issues = []
        for res in unit_results.values():
            if isinstance(res.payload, dict):
                all_issues.extend(res.payload.get("issues", ()))

        plan = PANMigrationPlan(
            addresses=tuple(_part("addresses", "addresses")),
            address_groups=tuple(_part("addresses", "address_groups")),
            services=tuple(_part("services", "services")),
            service_groups=tuple(_part("services", "service_groups")),
            schedules=tuple(_part("schedules", "schedules")),
            interfaces=tuple(_part("topology", "interfaces")),
            zones=tuple(_part("topology", "zones")),
            management_profiles=tuple(_part("topology", "management_profiles")),
            target_zone_references=tuple(_part("topology", "target_zone_references")),
            static_routes=tuple(_part("routing", "static_routes")),
            nat_rules=tuple(_part("nat", "nat_rules")),
            security_rules=tuple(_part("policies", "security_rules")),
            ike_crypto_profiles=tuple(_part("vpn", "ike_crypto_profiles")),
            ipsec_crypto_profiles=tuple(_part("vpn", "ipsec_crypto_profiles")),
            ike_gateways=tuple(_part("vpn", "ike_gateways")),
            ipsec_tunnels=tuple(_part("vpn", "ipsec_tunnels")),
            dhcp_servers=tuple(_part("dhcp", "dhcp_servers")),
            issues=tuple(all_issues),
        )

        settings = dict(target_settings)
        settings["planning_scope"] = scope
        service_names = dict(settings.pop("service_names", {}))
        if isinstance(mappings.get("service_names"), dict):
            service_names.update(mappings["service_names"])

        plan = allocate_plan_names(plan, service_names)
        plan = bind_vip_external_zones(plan, settings)

        # Build authoritative mapping requirements & apply user-supplied mappings.
        requirements = build_mapping_requirements(
            config, derived, include_configuration=False, planning_scope=scope,
        )
        base_decisions = build_decision_set(config, derived, requirements)
        updated = []
        for dec in base_decisions.decisions:
            if dec.key in mappings:
                raw = mappings[dec.key]
                if raw is None or (isinstance(raw, str) and not raw.strip()):
                    updated.append(replace(dec, value=None, review_state=PANDecisionReviewState.PENDING))
                else:
                    val = raw.strip() if isinstance(raw, str) else str(raw)
                    updated.append(replace(
                        dec, value=val, review_state=PANDecisionReviewState.CONFIRMED,
                        evidence_source="ENGINEER", evidence_type="EXPLICIT_MAPPING",
                        evidence_value=val, target_object=val,
                    ))
            else:
                updated.append(dec)
        current = PANMigrationDecisionSet(tuple(updated))

        target_findings = validate_against_target(config, current)
        predecessors = policy_order_predecessors(plan)
        dependencies = build_plan_dependency_index(plan, current, predecessors=predecessors)
        target_plan_findings = validate_target_plan(plan, (), target_findings, current, dependencies)
        dispositions, render_blockers = assess_target_plan(plan, (), target_findings, current, dependencies)

        if selected_keys is not None:
            unselected = [item_key(item) for item in _items(plan) if item_key(item) not in selected_keys]
            for key in expand_plan_dependents(dependencies, unselected):
                dispositions[key] = PANRenderDisposition.BLOCK
                render_blockers.setdefault(key, []).append("NOT_SELECTED_FOR_EXPORT")

        rendered, validation = PANSetRenderer()._render_with_validation(
            plan,
            predecessors=predecessors,
            dispositions=dispositions,
            render_blockers=render_blockers,
            decision_keys=dependencies.decision_keys_by_item,
            virtual_router_names=tuple(
                dec.value for dec in current.decisions
                if dec.target_field == "virtual_router" and dec.approved_operation == "CREATE"
                and dec.review_state is PANDecisionReviewState.CONFIRMED
            ),
        )
        guidance = build_support_guidance(plan, validation, current, target_findings)

        mapping_fields = [
            ConversionMappingField(
                key=dec.key,
                label=f"{dec.source_kind} '{dec.source_name}' → {dec.target_field}",
                family=_family_for_kind(dec.source_kind),
                value=dec.value,
                suggested_value=getattr(dec, "suggested_value", None),
                required=dec.mode in (PANDecisionMode.REQUIRED, PANDecisionMode.SUGGESTED),
                choices=tuple(getattr(dec, "choices", ()) or ()),
                status=(
                    "auto" if dec.mode is PANDecisionMode.AUTO
                    else "confirmed" if dec.review_state is PANDecisionReviewState.CONFIRMED and dec.value
                    else "pending"
                ),
                reason=getattr(dec, "reason", None),
                source_scope=dec.source_vdom or "root",
                source_name=dec.source_name,
            )
            for dec in current.decisions
            if dec.mode is not PANDecisionMode.UNSUPPORTED
        ]

        issue_messages = {item["code"]: item["message"] for item in rendered.report.get("issue_summary", ())}
        items: list[ConversionItem] = []
        for row in rendered.report.get("items", ()):
            disp = row.get("render_disposition", "")
            blockers = row.get("render_blockers") or ()
            if (row.get("command_renderable") and disp != "BLOCK") or disp == "REUSE" or row.get("satisfied"):
                st = ConversionItemStatus.CONVERTED
                reason = None
            elif any("MISSING" in str(b) or "PENDING" in str(b) or "DECISION" in str(b) for b in blockers):
                st = ConversionItemStatus.NEEDS_INPUT
                reason = "; ".join(issue_messages.get(b, b) for b in blockers) or "Mapping input required"
            elif disp == "EXCLUDE" or row.get("scope_excluded"):
                st = ConversionItemStatus.EXCLUDED
                reason = "; ".join(issue_messages.get(b, b) for b in blockers) or "Excluded within supported scope"
            else:
                st = ConversionItemStatus.BLOCKED
                reason = "; ".join(issue_messages.get(b, b) for b in blockers) or "Blocked by validation or dependency"
            items.append(ConversionItem(
                key=row.get("item_key") or f"{row.get('source_vdom','')}:{row.get('source_kind','')}:{row.get('source_name','')}",
                family=_family_for_kind(row.get("source_kind", "")),
                source_scope=row.get("source_vdom") or "root",
                source_kind=row.get("source_kind", ""),
                source_name=row.get("source_name", ""),
                target_kind=row.get("target_object_type", ""),
                target_name=row.get("target_name", ""),
                status=st,
                reason=reason,
                dependencies=tuple(row.get("dependencies") or ()),
                selectable=st is ConversionItemStatus.CONVERTED,
            ))

        diagnostics = [
            ConversionDiagnostic(
                code=getattr(f, "code", "FINDING"),
                severity=getattr(f, "severity", "warning"),
                message=getattr(f, "message", str(f)),
                family=_family_for_kind(getattr(f, "source_kind", "")),
                source_scope=getattr(f, "source_vdom", "") or "",
                source_name=getattr(f, "source_name", "") or "",
            )
            for f in (*target_findings, *target_plan_findings, *guidance)
        ]

        unresolved = [m for m in mapping_fields if m.required and m.status == "pending"]
        if not rendered.commands and not items:
            status = ConversionStatus.NO_CHANGES
        elif unresolved and not rendered.commands:
            status = ConversionStatus.NEEDS_INPUT
        elif any(i.status is ConversionItemStatus.BLOCKED for i in items) or scope != "full":
            status = ConversionStatus.PARTIAL
        elif rendered.commands:
            status = ConversionStatus.READY
        else:
            status = ConversionStatus.BLOCKED

        return AssembledOutput(
            status=status,
            commands=tuple(rendered.commands),
            items=tuple(items),
            mappings=tuple(mapping_fields),
            diagnostics=tuple(diagnostics),
            report={
                **rendered.report,
                "unit_summaries": {fam: res.report_fragment for fam, res in unit_results.items()},
            },
            is_partial=status is not ConversionStatus.READY,
        )


__all__ = ["CAPABILITIES", "FortiGateToPaloAltoProvider"]
