"""Executable capability handlers for FortiGate -> PAN-OS 11.1.

Each capability invokes its pair-native planning function directly and stores
typed native output in UnitResult.payload for L3 unit caching. No call to
run_migration_pipeline(), deterministic drafts, or approval documents occurs.
"""

from __future__ import annotations

from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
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
    ResolvedRun,
    RunContext,
    UnitContext,
    UnitResult,
)
from ..dependencies import key_matches_capability
from .decisions import (
    PANDecisionMode,
    PANMigrationDecisionSet,
    build_decision_set,
)
from .models import PANMigrationPlan
from .options import PANMigrationOptions
from .plan_dependencies import build_plan_dependency_index, policy_order_predecessors
from .planning.addresses import plan_addresses
from .planning.dhcp import plan_dhcp
from .planning.interfaces import interface_completion_required, plan_interfaces
from .planning.management_profiles import plan_management_profiles
from .planning.naming import allocate_plan_names
from .planning.nat import plan_nat
from .planning.policies import plan_policies
from .planning.routing import plan_routes
from .planning.schedules import plan_schedules
from .planning.services import plan_services
from .planning.topology import plan_topology
from .planning.vpn import attach_vpn_interfaces, plan_site_to_site_vpn
from .vpn_retirement import apply_vpn_retirement
from .recommendations.support_guidance import build_support_guidance
from .rendering.renderer import PANSetRenderer
from .requirements import build_mapping_requirements
from .target.plan_validation import assess_target_plan, validate_target_plan
from .target.profile import bind_vip_external_zones
from .target.validation import validate_against_target

FULL = frozenset({"full"})
FULL_OBJ = frozenset({"full", "objects"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})


def _consolidate_diagnostics(items, diagnostics):
    """Store repeated identical findings once with exact affected item keys.

    Ambiguous or unbound source identities and existing dependency evidence
    remain unchanged. Only identical scope, family, severity, code and message
    are merged; every affected configuration item remains traceable.
    """
    by_source = {}
    for item in items:
        by_source.setdefault((item.family, item.source_scope, item.source_name), []).append(item.key)
    groups = {}
    result = []
    vpn_groups = {}
    vpn_items = {item.key: item for item in items if item.family == "vpn"}
    for finding in diagnostics:
        if (finding.family == "vpn" and finding.code.startswith("VPN_")
                and len(finding.dependencies) == 1 and finding.dependencies[0] in vpn_items
                and not finding.target_kind and not finding.target_name):
            key = (finding.dependencies[0], finding.source_scope, finding.severity, finding.code, finding.message)
            vpn_groups.setdefault(key, []).append(finding)
            continue
        keys = by_source.get((finding.family, finding.source_scope, finding.source_name), ())
        if (len(keys) != 1 or finding.dependencies or finding.target_kind or finding.target_name
                or not finding.source_name):
            result.append(finding)
            continue
        group = (finding.family, finding.source_scope, finding.severity, finding.code, finding.message)
        groups.setdefault(group, []).append((finding, keys[0]))
    for members in groups.values():
        keys = tuple(dict.fromkeys(key for _, key in members))
        if len(keys) < 2:
            result.extend(finding for finding, _ in members)
        else:
            result.append(replace(members[0][0], source_name="", dependencies=keys))
    for key, members in vpn_groups.items():
        parent = vpn_items[key[0]]
        result.append(replace(members[0], source_name=parent.source_name))
    return tuple(result)


def _options_from_ctx(ctx: UnitContext) -> PANMigrationOptions:
    decisions, settings, service_names, _ = ctx.resolved
    # Keep the established family-specific mapping boundary. Only project the
    # already-resolved decisions; never rescan the source or build suggestions here.
    cap = next(cap for cap in CAPABILITIES if cap.family == ctx.family)
    relevant = PANMigrationDecisionSet(tuple(
        item for item in decisions.decisions if key_matches_capability(item.key, cap)
    ))
    names = service_names if "service_names" in ctx.options else {}
    return replace(relevant.to_options(), service_names=names, conversion_settings=settings)


def _handle_addresses(ctx: UnitContext) -> UnitResult:
    options = _options_from_ctx(ctx)
    addresses, groups, issues = plan_addresses(
        ctx.config, options, ctx.derived, include_vips=(ctx.scope == "full"),
    )
    return UnitResult(
        family="addresses",
        payload={"addresses": addresses, "address_groups": groups, "issues": issues},
        report_fragment={"address_count": len(addresses), "address_group_count": len(groups)},
    )


def _handle_services(ctx: UnitContext) -> UnitResult:
    options = _options_from_ctx(ctx)
    services, groups = plan_services(ctx.derived, options, ctx.config)
    return UnitResult(
        family="services",
        payload={"services": services, "service_groups": groups, "issues": ()},
        report_fragment={"service_count": len(services), "service_group_count": len(groups)},
    )


def _handle_schedules(ctx: UnitContext) -> UnitResult:
    options = _options_from_ctx(ctx)
    schedules = plan_schedules(ctx.config, options)
    return UnitResult(
        family="schedules",
        payload={"schedules": schedules, "issues": ()},
        report_fragment={"schedule_count": len(schedules)},
    )


def _handle_topology(ctx: UnitContext) -> UnitResult:
    options = _options_from_ctx(ctx)
    interfaces = plan_interfaces(ctx.config, options)
    mgmt_profiles = plan_management_profiles(ctx.config, options)
    zones = plan_topology(ctx.config, ctx.derived, options, ctx.resolved[3], include_configuration=(ctx.scope == "full"))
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
    options = _options_from_ctx(ctx)
    routes = plan_routes(ctx.config, options, ctx.derived)
    return UnitResult(
        family="routing",
        payload={"static_routes": routes, "issues": ()},
        report_fragment={"route_count": len(routes)},
    )


def _handle_nat(ctx: UnitContext) -> UnitResult:
    options = _options_from_ctx(ctx)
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
    options = _options_from_ctx(ctx)
    rules = plan_policies(ctx.config, options, ctx.derived)
    return UnitResult(
        family="policies",
        payload={"security_rules": rules, "issues": ()},
        report_fragment={"security_rule_count": len(rules)},
    )


def _handle_dhcp(ctx: UnitContext) -> UnitResult:
    options = _options_from_ctx(ctx)
    servers = plan_dhcp(ctx.config, options, ctx.derived)
    return UnitResult(
        family="dhcp",
        payload={"dhcp_servers": tuple(servers), "issues": ()},
        report_fragment={"dhcp_server_count": len(servers)},
    )


def _handle_vpn(ctx: UnitContext) -> UnitResult:
    options = _options_from_ctx(ctx)
    topology = ctx.dependency_results["topology"].payload.get("interfaces", ())
    vpn = plan_site_to_site_vpn(ctx.config, ctx.derived, options, topology_context=topology)
    return UnitResult(
        family="vpn",
        payload={"ike_crypto_profiles": vpn.ike_crypto_profiles,
                 "ipsec_crypto_profiles": vpn.ipsec_crypto_profiles,
                 "ike_gateways": vpn.ike_gateways, "ipsec_tunnels": vpn.ipsec_tunnels,
                 "issues": vpn.issues},
        report_fragment={"vpn_candidate_count": len({(t.source_vdom, t.source_name) for t in vpn.ipsec_tunnels}),
                         "vpn_target_tunnel_count": len(vpn.ipsec_tunnels),
                         "native_backup_vdoms": list(getattr(ctx.derived, "native_backup_vdoms", ())),
                         "vpn_snapshot_record_count": len(getattr(ctx.derived, "vpn_snapshot_records", ())),
                         "native_backup_rejections": [
                             {"scope": scope, "section": section, "reason": reason}
                             for scope, section, reason in getattr(ctx.derived, "native_backup_rejections", ())]},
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
        if key == "conversion_settings" or key in exact_keys:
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
        eligibility="Interfaces and zones mapped to explicit PAN-OS targets",
        handler=_handle_topology,
        required_mappings=("target_interface", "target_zone"),
        global_mapping_keys=("target_vsys", "virtual_router"),
        dependencies=(),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "zone", "vdom"}),
            target_fields=frozenset({"target_interface", "target_zone", "vsys", "target_vsys", "virtual_router", "parent_interface", "vlan_id", "management_profile"}),
        ),
    ),
    ConversionCapability(
        family="vpn",
        display_name="Site-to-site VPN",
        eligibility="Conservative static route-based VPN candidates with secure completion",
        handler=_handle_vpn,
        dependencies=("topology",),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "vdom"}),
            target_fields=frozenset({"target_interface", "vsys", "target_vsys", "virtual_router"}),
        ),
    ),
    ConversionCapability(
        family="routing",
        display_name="Static Routes",
        eligibility="Static routes referencing mapped interfaces and virtual router",
        handler=_handle_routing,
        required_mappings=("virtual_router",),
        global_mapping_keys=("virtual_router",),
        dependencies=("topology",),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "vdom"}),
            target_fields=frozenset({"virtual_router", "target_interface", "vsys"}),
        ),
    ),
    ConversionCapability(
        family="nat",
        display_name="NAT / VIP / IP Pools",
        eligibility="DNAT VIPs, Central SNAT, and IP pools preserving precedence",
        handler=_handle_nat,
        required_mappings=("target_zone", "external_zone"),
        dependencies=("addresses", "services", "topology"),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "zone", "vdom"}),
            target_fields=frozenset({"target_interface", "target_zone", "external_zone", "vsys", "virtual_router"}),
        ),
    ),
    ConversionCapability(
        family="policies",
        display_name="Security Policies",
        eligibility="Ordered IPv4/IPv6 firewall policies within mapped scope",
        handler=_handle_policies,
        required_mappings=("target_zone", "target_vsys"),
        dependencies=("addresses", "services", "schedules", "topology", "nat"),
        cache_boundary="atomic_group",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "zone", "vdom"}),
            target_fields=frozenset({"target_zone", "vsys", "target_interface"}),
        ),
    ),
    ConversionCapability(
        family="dhcp",
        display_name="DHCP Servers",
        eligibility="Supported DHCP servers on mapped interfaces",
        handler=_handle_dhcp,
        required_mappings=("target_interface",),
        dependencies=("topology",),
        cache_boundary="family",
        scopes=FULL,
        mapping_key_matcher=_fg_mapping_matcher(
            source_kinds=frozenset({"interface", "vdom"}),
            target_fields=frozenset({"target_interface", "vsys"}),
        ),
    ),
)


class FortiGateToPaloAltoProvider:
    pair_id = "fortigate_to_palo_alto"
    source_vendor = "fortigate"
    target_vendor = "palo_alto"
    target_version = "11.1"
    converter_version = "12"

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return CAPABILITIES

    def resolve_context(self, ctx: RunContext) -> ResolvedRun:
        requirements = build_mapping_requirements(
            ctx.config, ctx.derived, include_configuration=False, planning_scope=ctx.scope,
        )
        decisions = build_decision_set(ctx.config, ctx.derived, requirements, mappings=ctx.options)
        settings = ctx.options.get("conversion_settings", {})
        if not isinstance(settings, dict):
            raise ValueError("conversion_settings must be an object")
        settings = {**settings, "planning_scope": ctx.scope}
        service_names = ctx.options.get("service_names", {})
        if not isinstance(service_names, dict):
            raise ValueError("service_names must be an object")
        # Validate even on a warm semantic-unit cache hit.
        settings = PANMigrationOptions(service_names=service_names, conversion_settings=settings).conversion_settings
        # The former include_configuration=True scan supplied only these zone keys.
        zone_keys = set(requirements["required_zone_keys"])
        if ctx.scope == "full":
            zone_keys.update((zone.vdom or "root", zone.name) for zone in ctx.config.network.zones if zone.name)
        inputs = {
            cap.family: tuple((d.key, d.value, d.evidence_source) for d in decisions.decisions
                              if key_matches_capability(d.key, cap))
            for cap in CAPABILITIES
        }
        return ResolvedRun((decisions, settings, service_names, tuple(sorted(zone_keys))), inputs)

    def finalize(
        self,
        unit_results: Mapping[str, UnitResult],
        *,
        analysis: Any,
        source_digest: str,
        scope: str,
        resolved: Any,
    ) -> AssembledOutput:
        config = analysis.extracted.config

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
            dhcp_servers=tuple(_part("dhcp", "dhcp_servers")),
            ike_crypto_profiles=tuple(_part("vpn", "ike_crypto_profiles")),
            ipsec_crypto_profiles=tuple(_part("vpn", "ipsec_crypto_profiles")),
            ike_gateways=tuple(_part("vpn", "ike_gateways")),
            ipsec_tunnels=tuple(_part("vpn", "ipsec_tunnels")),
            issues=tuple(all_issues),
        )

        current, settings, service_names, _ = resolved
        if scope == "full":
            plan = attach_vpn_interfaces(plan, config, current.to_options())
            plan = apply_vpn_retirement(plan, config, analysis.derived)
        plan = allocate_plan_names(plan, service_names)
        plan = bind_vip_external_zones(plan, settings)

        target_findings = validate_against_target(config, current)
        predecessors = policy_order_predecessors(plan)
        dependencies = build_plan_dependency_index(plan, current, predecessors=predecessors)
        target_plan_findings = validate_target_plan(plan, (), target_findings, current, dependencies)
        dispositions, render_blockers = assess_target_plan(plan, (), target_findings, current, dependencies)

        rendered, validation = PANSetRenderer()._render_with_validation(
            plan,
            predecessors=predecessors,
            dispositions=dispositions,
            render_blockers=render_blockers,
            decision_keys=dependencies.decision_keys_by_item,
            virtual_router_names=(),
        )
        guidance = build_support_guidance(plan, validation, current, target_findings)

        mapping_fields = [
            ConversionMappingField.project(
                key=dec.key,
                label=f"{dec.source_kind} '{dec.source_name}' → {dec.target_field}",
                family=_family_for_kind(dec.source_kind),
                value=dec.value,
                required=dec.mode in (PANDecisionMode.REQUIRED, PANDecisionMode.RESOLVED),
                choices=tuple(getattr(dec, "choices", ()) or ()),
                resolved=bool(dec.value),
                provenance={"SOURCE": "source", "ENGINEER": "override", "TARGET": "assumption",
                            "DERIVED": "derived"}.get(dec.evidence_source, "assumption"),
                reason=getattr(dec, "reason", None),
                source_scope=dec.source_vdom or "root",
                source_name=dec.source_name,
            )
            for dec in current.decisions
            if dec.mode is not PANDecisionMode.UNSUPPORTED
        ]

        # Issue summaries aggregate codes across the whole plan. Their first
        # message is not evidence for another object's blocker.
        items: list[ConversionItem] = []
        for row in rendered.report.get("items", ()):
            if (row.get("source_object_type") in {"ike_crypto_profile", "ipsec_crypto_profile", "ike_gateway", "ipsec_tunnel"}
                    or row.get("source_object_type") == "interface" and row.get("source_kind") == "ipsec_phase1"):
                continue
            disp = row.get("render_disposition", "")
            blockers = row.get("render_blockers") or ()
            scoped_reason = "; ".join(dict.fromkeys(row.get("blocking_reasons") or ()))
            if (row.get("command_renderable") and disp != "BLOCK") or disp == "REUSE" or row.get("satisfied"):
                st = ConversionItemStatus.CONVERTED
                reason = next((w for w in row.get("warnings", ()) if interface_completion_required(w)), None)
            elif any("MISSING" in str(b) or "PENDING" in str(b) or "DECISION" in str(b) for b in blockers):
                st = ConversionItemStatus.NEEDS_INPUT
                reason = scoped_reason or "Mapping input required"
            elif disp == "EXCLUDE" or row.get("scope_excluded"):
                st = ConversionItemStatus.EXCLUDED
                reason = scoped_reason or "Excluded within supported scope"
            else:
                st = ConversionItemStatus.BLOCKED
                reason = scoped_reason or "Blocked by validation or dependency"
            items.append(ConversionItem(
                key=row.get("item_key") or f"{row.get('source_vdom','')}:{row.get('source_kind','')}:{row.get('source_name','')}",
                family=_family_for_kind(row.get("source_kind", "")),
                source_scope=row.get("source_vdom") or "root",
                source_kind=row.get("source_kind", ""),
                source_name=row.get("source_name", ""),
                target_kind=row.get("source_object_type", ""),
                target_name=row.get("target_name", ""),
                status=st,
                reason=reason,
                dependencies=tuple(row.get("dependencies") or ()),
            ))

        vpn_groups = {}
        for candidate in rendered.report.get("vpn_candidates", ()):
            vpn_groups.setdefault((candidate["source_vdom"], candidate["source_name"]), []).append(candidate)
        for (vdom, name), candidates in vpn_groups.items():
            first = candidates[0]
            gateway, ike = first["gateway"], first["ike_crypto_profile"]
            details = [
                ("IKE gateway", gateway["target_name"]),
                ("Egress interface", gateway["interface"]),
                ("Peer", gateway["peer_address"]),
                ("IKE crypto", f"{ike['target_name']} / {', '.join(ike['encryption'])} / "
                 f"{', '.join(ike['hash_algorithms'])} / {', '.join(ike['dh_groups'])} / {ike['lifetime_seconds']} s"),
            ]
            proxy_count = 0
            for candidate in candidates:
                tunnel, esp = candidate["tunnel"], candidate["ipsec_crypto_profile"]
                proxy_count += len(tunnel["proxy_ids"])
                details.extend([
                    ("IPsec tunnel", f"{tunnel['target_name']} / {tunnel['interface']}"),
                    ("IPsec crypto", f"{esp['target_name']} / {', '.join(esp['encryption'])} / "
                     f"{', '.join(esp['authentication'])} / {esp['dh_group']} / {esp['lifetime_seconds']} s"),
                    *[("Proxy ID", f"{p['local']} → {p['remote']} / protocol {p['protocol']} / "
                       f"ports {p['local_port']} → {p['remote_port']}") for p in tunnel["proxy_ids"]],
                ])
            details.extend(("Required action", action) for action in gateway["completion_actions"])
            items.append(ConversionItem(
                key=f"vpn-candidate:{vdom}:{name}",
                family="vpn", source_scope=vdom, source_kind="ipsec_phase1",
                source_name=name, target_kind="ipsec_tunnel",
                target_name=first["tunnel"]["target_name"], status=ConversionItemStatus.NEEDS_INPUT,
                reason=(f"Action required. {gateway['ike_version']} IKE, peer {gateway['peer_address']}, "
                        f"{len(candidates)} tunnel(s), {proxy_count} proxy IDs. "
                        "Configure the pre-shared key securely and verify identity and routing. VPN export is held."),
                details=tuple(details),
            ))

        # A failed planner may produce issues without any rendered item. Inventory
        # must still contain the source VPN, not a synthetic warning per selector.
        vpn_row_keys = {}
        if scope == "full":
            candidates = {(item.source_scope, item.source_name): item for item in items
                          if item.family == "vpn" and item.source_kind == "ipsec_phase1"}
            issue_index = {}
            for issue in validation.issues:
                ref = issue.source
                if ref.source_kind and "ipsec" in ref.source_kind:
                    issue_index.setdefault((ref.source_vdom or "root", ref.source_kind, ref.source_name), []).append(issue.message)
            for parent_kind, child_kind in (("ipsec_phase1", "ipsec_phase2"),
                                            ("ipsec_policy_phase1", "ipsec_policy_phase2")):
                children = {}
                for child in collection_at(config, (COLLECTION_DOMAINS[child_kind], child_kind)):
                    children.setdefault((child.vdom or "root", child.phase1name), []).append(child)
                parent_keys = set()
                for parent in collection_at(config, (COLLECTION_DOMAINS[parent_kind], parent_kind)):
                    identity = (parent.vdom or "root", parent.name)
                    if identity in parent_keys:
                        continue
                    parent_keys.add(identity)
                    vdom, name = identity
                    refs = [(vdom, parent_kind, name), *((vdom, child_kind, child.name)
                            for child in children.get(identity, ()))]
                    messages = list(dict.fromkeys(message for ref in refs for message in issue_index.get(ref, ())))
                    existing = candidates.get(identity) if parent_kind == "ipsec_phase1" else None
                    if existing:
                        key = existing.key
                    else:
                        key = f"vpn-source:{json.dumps([vdom, parent_kind, name], separators=(',', ':'))}"
                        items.append(ConversionItem(
                            key=key, family="vpn", source_scope=vdom, source_kind=parent_kind,
                            source_name=name, target_kind="ipsec_tunnel", target_name="",
                            status=ConversionItemStatus.BLOCKED,
                            reason=messages[0] if messages else "VPN candidate could not be validated",
                            details=tuple(("Phase 2", child.name) for child in children.get(identity, ()))
                                    + tuple(("Finding", message) for message in messages[1:]),
                        ))
                    for ref in refs:
                        # Duplicate selector names cannot identify a unique parent.
                        if ref in vpn_row_keys and vpn_row_keys[ref] != key:
                            vpn_row_keys[ref] = None
                        else:
                            vpn_row_keys[ref] = key
                for identity, orphan_children in children.items():
                    if identity in parent_keys:
                        continue
                    for child in orphan_children:
                        vdom, name = child.vdom or "root", child.name
                        ref = (vdom, child_kind, name)
                        if ref in vpn_row_keys:
                            continue
                        key = f"vpn-source:{json.dumps([vdom, child_kind, name], separators=(',', ':'))}"
                        vpn_row_keys[ref] = key
                        items.append(ConversionItem(
                            key=key, family="vpn", source_scope=vdom, source_kind=child_kind,
                            source_name=name, target_kind="ipsec_tunnel", status=ConversionItemStatus.BLOCKED,
                            reason=next(iter(issue_index.get(ref, ())), "Phase 1 parent is unresolved"),
                        ))

        diagnostics = [
            ConversionDiagnostic(
                code=getattr(f, "code", "FINDING"),
                severity="info" if getattr(f, "resolution_type", None) == "SOURCE_ONLY" else getattr(f, "severity", "warning"),
                message=getattr(f, "message", getattr(f, "why", str(f))),
                family=_family_for_kind(getattr(f, "source_kind", "")),
                source_scope=getattr(f, "source_vdom", "") or "",
                source_name=getattr(f, "source_name", "") or "",
                target_kind=getattr(f, "target_kind", "") or "",
                target_name=getattr(f, "target_name", None) or getattr(f, "target_object", None) or "",
                dependencies=tuple(dict.fromkeys((
                    *(getattr(f, "affected_item_keys", ()) or ()),
                    *([vpn_row_keys[identity]] if (identity := (getattr(f, "source_vdom", None) or "root",
                        getattr(f, "source_kind", None), getattr(f, "source_name", None))) in vpn_row_keys
                        and vpn_row_keys[identity] else ()),
                ))),
            )
            for f in (*target_findings, *target_plan_findings, *guidance)
        ]
        vpn_issues = [issue for issue in plan.issues if issue.code.startswith("VPN_")]
        # Compact workspace diagnostics, while retaining exact affected native
        # source identities in the exported report.
        vpn_findings = {}
        for issue in validation.issues:
            if not issue.code.startswith("VPN_"):
                continue
            ref = issue.source
            identity = (ref.source_vdom or "root", ref.source_kind, ref.source_name)
            parent_key = vpn_row_keys.get(identity)
            key = (parent_key or identity, issue.code, issue.message)
            entry = vpn_findings.setdefault(key, {
                "item_key": parent_key, "code": issue.code, "message": issue.message,
                "affected_source_records": [],
            })
            record = {"source_vdom": identity[0], "source_kind": identity[1], "source_name": identity[2]}
            if record not in entry["affected_source_records"]:
                entry["affected_source_records"].append(record)
        unresolved = [m for m in mapping_fields if m.required and m.status != "resolved"]
        if vpn_issues and not rendered.commands and not items:
            status = ConversionStatus.BLOCKED
        elif vpn_issues or any(interface_completion_required(w) for item in plan.interfaces for w in item.warnings):
            status = ConversionStatus.PARTIAL
        elif not rendered.commands and not items:
            status = ConversionStatus.NO_CHANGES
        elif unresolved and not rendered.commands:
            status = ConversionStatus.NEEDS_INPUT
        elif any(i.status in (ConversionItemStatus.BLOCKED, ConversionItemStatus.NEEDS_INPUT) for i in items):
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
            diagnostics=_consolidate_diagnostics(items, diagnostics),
            report={
                **rendered.report,
                "vpn_findings": list(vpn_findings.values()),
                "unit_summaries": {fam: res.report_fragment for fam, res in unit_results.items()},
            },
            is_partial=status is not ConversionStatus.READY,
        )


__all__ = ["CAPABILITIES", "FortiGateToPaloAltoProvider"]
