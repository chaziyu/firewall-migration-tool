"""Executable capability handlers for PAN-OS -> FortiGate 7.4.6.

Calls pair-native planning functions directly per family and caches typed
results in L3. Removes legacy planner wrapper and unrelated manual_inventory().
"""

from __future__ import annotations

from dataclasses import asdict, replace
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
from .design.proposals import build_target_proposals
from .models import FGMigrationPlan, FGPlannedItem, digest
from .options import FGMigrationOptions
from .planning.context import PlanningContext
from .planning.nat import link_nat_and_policies, plan_nat
from .planning.objects import plan_addresses, plan_schedules, plan_services
from .planning.policies import plan_default_policies, plan_policies
from .planning.source_findings import classify_extraction_findings, classify_validation_findings
from .planning.source_scope import identity, in_scope, select_source_scope, source_scopes
from .planning.topology import plan_interfaces, plan_routes, plan_zones
from .planning.vpn import plan_vpn
from .rendering.renderer import FGCLIRenderer
from .requirements import build_mapping_requirements
from .target.profile import profile_findings
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity

INDEPENDENT_FAMILIES = frozenset({"address", "address_group", "service", "service_group", "schedule", "manual"})


def _scope_topology_blockers(items: list[Any], issues: Any, scope: Any) -> tuple[list[Any], list[Any]]:
    """Preserve PAN-OS source topology blockers scoped to the selected device/VSYS."""
    global_issues: list[Any] = []
    if scope is None:
        return items, list(issues or ())
    for issue in issues or ():
        if (
            issue.category not in {"interface-topology", "interface-import"}
            or issue.source_scope is None
            or issue.source_scope.kind not in {"device", "vsys"}
        ):
            global_issues.append(issue)
            continue
        issue_scope = pan_scope_identity(issue.source_scope)
        reason = "Source topology: " + issue.message
        device = issue.source_scope.device_serial or issue.source_scope.device_name
        if not device:
            global_issues.append(issue)
            continue
        same_device = device == (scope.device_serial or scope.device_name)
        relevant = same_device and (
            issue.source_scope.kind == "device" or issue_scope == pan_scope_identity(scope)
        )
        affected = {
            item.key for item in items
            if relevant and item.family == "interface"
            and item.source_name == issue.source_name
            and item.source_scope == issue_scope
        }
        if relevant:
            items = [
                replace(item, reasons=tuple(dict.fromkeys((*item.reasons, reason))))
                if item.key in affected or (not affected and item.family not in INDEPENDENT_FAMILIES)
                else item
                for item in items
            ]
        if not affected:
            key = "source-topology:" + digest((issue_scope, issue.source_name, issue.message))
            if not any(item.key == key for item in items):
                items.append(FGPlannedItem(
                    key, "manual", issue_scope, issue.source_name or "Source topology", "",
                    "source_topology", "", "", reasons=(reason,), disposition="BLOCK",
                ))
    return items, global_issues

FULL = frozenset({"full"})
FULL_OBJ = frozenset({"full", "objects"})
FULL_ADDR = frozenset({"full", "addresses", "objects"})
FULL_SVC = frozenset({"full", "services", "objects"})
_READY = frozenset({"CREATE", "CONFIGURE"})


def _resolve_context(ctx: RunContext) -> ResolvedRun:
    try:
        requested = FGMigrationOptions(**ctx.options)
    except TypeError as exc:
        raise ValueError("Invalid PAN-OS to FortiGate conversion options") from exc
    parsed, proposals = build_target_proposals(
        ctx.config, requested, planning_scope=ctx.scope,
    )
    # The pair resolver supplies effective mappings. Source-scope and policy
    # validation below still reject ambiguous selections and source overrides.
    scope, findings = select_source_scope(ctx.config, parsed)
    if requested.policy_settings:
        rules = {
            identity(rule, "policy"): rule
            for rule in ctx.config.firewall.security_rules
            if scope and in_scope(rule, scope)
        }
        for key, fields in requested.policy_settings.items():
            if key not in rules or any(getattr(rules[key], field) is not None for field in fields):
                raise ValueError("Policy choices cannot override explicit source values or select another scope")
    # Object units consume only the selected source/target identity. Traffic
    # units consume the effective proposals, which can change together.
    identity_inputs = {"source_scope": parsed.source_scope, "vdom": parsed.vdom}
    traffic_inputs = {
        **identity_inputs, "interfaces": parsed.interfaces, "zones": parsed.zones,
        "routers": parsed.routers, "profile": parsed.profile,
    }
    return ResolvedRun(
        (parsed, tuple(proposals), scope, tuple(findings)),
        {
            "addresses": identity_inputs,
            "services": identity_inputs,
            "schedules": {**identity_inputs, "timezone": parsed.timezone},
            "topology": traffic_inputs,
            "nat": traffic_inputs,
            "policies": parsed.to_dict(),
        },
    )


def _build_ctx(unit_ctx: UnitContext) -> tuple[PlanningContext, FGMigrationOptions, list[dict[str, Any]], list[Any]]:
    parsed, proposals, scope, findings = unit_ctx.resolved
    # PlanningContext owns mutable generated services and overlap indexes.
    # Each unit must retain its own instance.
    pctx = PlanningContext(
        unit_ctx.config, unit_ctx.analysis.relationships, unit_ctx.analysis.transformations, parsed, scope,
        planning_scope=unit_ctx.scope,
    )
    return pctx, parsed, list(proposals), list(findings)


def _handle_addresses(ctx: UnitContext) -> UnitResult:
    pctx, _, _, findings = _build_ctx(ctx)
    items = tuple(plan_addresses(pctx))
    return UnitResult(family="addresses", payload={"items": items, "findings": tuple(findings)}, report_fragment={"count": len(items)})


def _handle_services(ctx: UnitContext) -> UnitResult:
    pctx, _, _, findings = _build_ctx(ctx)
    items = tuple(plan_services(pctx))
    return UnitResult(
        family="services",
        payload={
            "items": items,
            "predefined_services": tuple(pctx.predefined_services.values()),
            "dnat_services": tuple(pctx.dnat_services.values()),
            "findings": tuple(findings),
        },
        report_fragment={"count": len(items)},
    )


def _handle_schedules(ctx: UnitContext) -> UnitResult:
    pctx, _, _, findings = _build_ctx(ctx)
    items = tuple(plan_schedules(pctx))
    return UnitResult(family="schedules", payload={"items": items, "findings": tuple(findings)}, report_fragment={"count": len(items)})


def _handle_topology(ctx: UnitContext) -> UnitResult:
    pctx, parsed, _, findings = _build_ctx(ctx)
    interfaces = tuple(plan_interfaces(pctx))
    vpn_items_raw, tunnel_map, consumed_vpn_sources = plan_vpn(pctx, interfaces)
    vpn_items = tuple(vpn_items_raw)
    zones = tuple(plan_zones(pctx, interfaces, tunnel_to_phase1=tunnel_map))
    routes = tuple(plan_routes(pctx, interfaces, tunnel_to_phase1=tunnel_map))
    return UnitResult(
        family="topology",
        payload={
            "interfaces": interfaces,
            "zones": zones,
            "routes": routes,
            "vpn": vpn_items,
            "tunnel_to_phase1": dict(tunnel_map),
            "consumed_vpn_sources": tuple(consumed_vpn_sources),
            "predefined_services": tuple(pctx.predefined_services.values()),
            "dnat_services": tuple(pctx.dnat_services.values()),
            "findings": tuple((*findings, *profile_findings(parsed))),
        },
        report_fragment={"interfaces": len(interfaces), "zones": len(zones), "routes": len(routes), "vpn": len(vpn_items)},
    )


def _handle_nat(ctx: UnitContext) -> UnitResult:
    pctx, _, _, findings = _build_ctx(ctx)
    nat_items = tuple(plan_nat(pctx))
    return UnitResult(
        family="nat",
        payload={
            "items": nat_items,
            "predefined_services": tuple(pctx.predefined_services.values()),
            "dnat_services": tuple(pctx.dnat_services.values()),
            "findings": tuple(findings),
        },
        report_fragment={"count": len(nat_items)},
    )


def _handle_policies(ctx: UnitContext) -> UnitResult:
    pctx, parsed, _, findings = _build_ctx(ctx)
    policies = list(plan_policies(pctx))
    topo = ctx.dependency_results.get("topology")
    zones = topo.payload.get("zones", ()) if topo and isinstance(topo.payload, dict) else ()
    nat_res = ctx.dependency_results.get("nat")
    nat_items = list(nat_res.payload.get("items", ())) if nat_res and isinstance(nat_res.payload, dict) else []
    linked_policies = tuple(link_nat_and_policies(pctx, nat_items, policies))
    if linked_policies:
        if parsed.profile.get("intrazone_fallback") == "generate":
            defaults = tuple(plan_default_policies(pctx, zones, linked_policies, start_index=len(linked_policies) + 1))
        else:
            defaults = (FGPlannedItem(
                "default-behavior:" + (parsed.source_scope or ""),
                "manual",
                parsed.source_scope or "",
                "Default security and intrazone behavior",
                "",
                "default_behavior",
                parsed.vdom,
                "",
                reasons=("Default security and intrazone equivalence remains manual; generated zones explicitly deny intrazone traffic.",),
                disposition="BLOCK",
            ),)
    else:
        defaults = ()
    return UnitResult(
        family="policies",
        payload={
            "policies": linked_policies,
            "default_policies": defaults,
            "nat_items": tuple(nat_items),
            "predefined_services": tuple(pctx.predefined_services.values()),
            "dnat_services": tuple(pctx.dnat_services.values()),
            "findings": tuple(findings),
        },
        report_fragment={"policies": len(linked_policies), "default_policies": len(defaults)},
    )


CAPABILITIES: tuple[ConversionCapability, ...] = (
    ConversionCapability(
        family="addresses",
        display_name="Addresses & Address Groups",
        eligibility="IPv4/IPv6 addresses and address groups within selected VSYS",
        handler=_handle_addresses,
        global_mapping_keys=("source_scope", "vdom", "profile"),
        cache_boundary="family",
        scopes=FULL_ADDR,
    ),
    ConversionCapability(
        family="services",
        display_name="Services & Service Groups",
        eligibility="Custom TCP/UDP services and groups within selected VSYS",
        handler=_handle_services,
        global_mapping_keys=("source_scope", "vdom", "profile"),
        cache_boundary="family",
        scopes=FULL_SVC,
    ),
    ConversionCapability(
        family="schedules",
        display_name="Schedules",
        eligibility="PAN-OS schedules within selected VSYS",
        handler=_handle_schedules,
        global_mapping_keys=("source_scope", "vdom", "profile"),
        cache_boundary="family",
        scopes=FULL_OBJ,
    ),
    ConversionCapability(
        family="topology",
        display_name="Interfaces, Zones, Routes & VPN",
        eligibility="Mapped L3/subinterface/tunnel interfaces, zones, routes, and IPsec VPN",
        handler=_handle_topology,
        required_mappings=("interfaces", "zones"),
        global_mapping_keys=("source_scope", "vdom", "profile"),
        cache_boundary="atomic_group",
        scopes=FULL,
    ),
    ConversionCapability(
        family="nat",
        display_name="NAT Rules",
        eligibility="Supported NAT rules in FortiGate Central NAT mode",
        handler=_handle_nat,
        required_mappings=("interfaces", "zones"),
        global_mapping_keys=("source_scope", "vdom", "profile"),
        dependencies=("addresses", "services", "topology"),
        cache_boundary="atomic_group",
        scopes=FULL,
    ),
    ConversionCapability(
        family="policies",
        display_name="Security Rules",
        eligibility="Ordered PAN-OS security rules within selected scope",
        handler=_handle_policies,
        required_mappings=("interfaces", "zones", "policy_settings", "security_profiles"),
        global_mapping_keys=("source_scope", "vdom", "profile"),
        dependencies=("addresses", "services", "schedules", "topology", "nat"),
        cache_boundary="atomic_group",
        scopes=FULL,
    ),
)


class PaloAltoToFortiGateProvider:
    pair_id = "palo_alto_to_fortigate"
    source_vendor = "palo_alto"
    target_vendor = "fortigate"
    target_version = "7.4.6"
    converter_version = "2"

    def capabilities(self) -> tuple[ConversionCapability, ...]:
        return CAPABILITIES

    def resolve_context(self, ctx: RunContext) -> ResolvedRun:
        return _resolve_context(ctx)

    def finalize(
        self,
        unit_results: Mapping[str, UnitResult],
        *,
        analysis: Any,
        source_digest: str,
        scope: str,
        resolved: Any,
    ) -> AssembledOutput:
        source = getattr(analysis, "config", analysis)
        relationships = analysis.relationships
        transformations = analysis.transformations
        parsed, proposals, sel_scope, _ = resolved

        def _items(fam: str, key: str = "items") -> tuple:
            res = unit_results.get(fam)
            if res is None or not isinstance(res.payload, dict):
                return ()
            return tuple(res.payload.get(key, ()))

        pol_res = unit_results.get("policies")
        nat_items = _items("policies", "nat_items") if pol_res else _items("nat", "items")
        gen_services_by_key: dict[str, Any] = {}
        for fam in ("addresses", "services", "schedules", "topology", "nat", "policies"):
            for svc in _items(fam, "predefined_services"):
                gen_services_by_key.setdefault(svc.key, svc)
            for svc in _items(fam, "dnat_services"):
                gen_services_by_key.setdefault(svc.key, svc)
        all_plan_items = (
            *_items("addresses"),
            *_items("services"),
            *_items("schedules"),
            *_items("topology", "interfaces"),
            *_items("topology", "zones"),
            *_items("topology", "routes"),
            *_items("topology", "vpn"),
            *nat_items,
            *_items("policies", "policies"),
            *gen_services_by_key.values(),
            *_items("policies", "default_policies"),
        )
        all_findings: list[Any] = []
        for res in unit_results.values():
            if isinstance(res.payload, dict):
                all_findings.extend(res.payload.get("findings", ()))

        rel_issues = relationships.relationship_issues
        scoped_items, global_issues = _scope_topology_blockers(list(all_plan_items), rel_issues, sel_scope)
        if scope != "full":
            scoped_items = [item for item in scoped_items if item.family != "manual"]

        ext_issues = getattr(source, "extraction_issues", ()) or ()
        extraction_findings = classify_extraction_findings(ext_issues, scoped_items, sel_scope) if sel_scope is not None else ()
        all_findings.extend(f.message for f in extraction_findings if f.scope == "GLOBAL_FATAL")
        if global_issues:
            reason = "Source extraction or topology is incomplete; correct the source before executable conversion."
            scoped_items = [
                replace(item, reasons=tuple(dict.fromkeys((*item.reasons, reason))))
                if item.family not in INDEPENDENT_FAMILIES else item
                for item in scoped_items
            ]
            scoped_items.append(FGPlannedItem(
                "source-global-issues:" + (parsed.source_scope or ""),
                "manual",
                parsed.source_scope or "",
                "Source topology",
                "",
                "source_topology",
                "",
                "",
                reasons=(reason,),
                disposition="BLOCK",
            ))

        plan = FGMigrationPlan(
            items=tuple(scoped_items),
            findings=tuple(dict.fromkeys(all_findings)),
            scoped_findings=tuple(dict.fromkeys(extraction_findings)),
        )
        validation = getattr(analysis, "validation", None)
        issues = getattr(validation, "issues", ()) if validation is not None else ()
        scoped = classify_validation_findings(issues, plan.items, sel_scope)
        if scoped:
            plan = replace(
                plan,
                scoped_findings=tuple(dict.fromkeys((*plan.scoped_findings, *scoped))),
                findings=tuple(dict.fromkeys((*plan.findings, *(f.message for f in scoped if f.scope == "GLOBAL_FATAL")))),
            )

        renderer = FGCLIRenderer()
        rows = renderer.describe(plan)
        ready_keys: set[str] = set()
        items: list[ConversionItem] = []
        for row in rows:
            disp = row.get("render_disposition", "")
            blockers = row.get("blocking_reasons") or row.get("blockers") or ()
            if (disp in _READY and not blockers) or disp == "REUSE":
                st = ConversionItemStatus.CONVERTED
                ready_keys.add(row["key"])
            elif any(
                "missing" in str(b).lower()
                or "unmapped" in str(b).lower()
                or "not mapped" in str(b).lower()
                or (
                    ("mapping" in str(b).lower() or "required" in str(b).lower())
                    and "conflict" not in str(b).lower()
                    and "overlaps multiple" not in str(b).lower()
                )
                for b in blockers
            ):
                st = ConversionItemStatus.NEEDS_INPUT
            elif disp == "EXCLUDE":
                st = ConversionItemStatus.EXCLUDED
            else:
                st = ConversionItemStatus.BLOCKED
            items.append(ConversionItem(
                key=row["key"],
                family=str(row.get("family", row.get("object_type", "general"))),
                source_scope=str(row.get("source_scope", parsed.source_scope or "")),
                source_kind=str(row.get("source_kind", row.get("object_type", ""))),
                source_name=str(row.get("source_name", row["key"])),
                target_kind=str(row.get("target_kind", "")),
                target_name=str(row.get("target_name", "")),
                status=st,
                reason="; ".join(str(b) for b in blockers) or None,
                dependencies=tuple(row.get("dependencies") or ()),
            ))

        rendered = renderer.render(plan, parsed)

        if scope == "full":
            raw_reqs = build_mapping_requirements(source, transformations, parsed)
        else:
            raw_reqs = [
                {"key": "source_scope", "label": "Source device / VSYS", "choices": source_scopes(source), "value": parsed.source_scope},
                {"key": "vdom", "label": "Target VDOM", "value": parsed.vdom},
            ]
        prop_map = {r["key"]: r for r in proposals}
        mapping_fields = [
            ConversionMappingField.project(
                key=req["key"],
                label=req.get("label", req["key"]),
                family=req.get("family", "general"),
                value=req.get("value"),
                required=bool(req.get("required", True)),
                choices=tuple(req.get("choices") or ()),
                resolved=req.get("value") not in (None, ""),
                provenance=("override" if req["key"] not in prop_map and req.get("value") not in (None, "")
                            and req["key"] != "source_scope"
                            else "source" if req["key"] == "source_scope" or prop_map.get(req["key"], {}).get("evidence_source") == "SOURCE"
                            else "assumption" if prop_map.get(req["key"], {}).get("evidence_source") == "ASSUMED_LAYOUT"
                            else "derived" if req["key"] in prop_map else None),
                reason=req.get("reason") or (prop_map[req["key"]].get("reason") if req["key"] in prop_map else None),
                input_type="number" if req["key"].startswith("routers:") else "text",
                mapping_path=(("policy_settings", req["policy_key"], req["field"]) if "policy_key" in req
                              else tuple(req["key"].split(":", 1)) if ":" in req["key"] else ()),
            )
            for req in raw_reqs
        ]

        diagnostics = [
            ConversionDiagnostic(
                code=getattr(f, "code", "SCOPED_FINDING"),
                severity="error" if getattr(f, "scope", "") == "GLOBAL_FATAL" else "warning",
                message=getattr(f, "message", str(f)),
                family="general",
                source_scope=getattr(f, "source_scope", "") or "",
                target_name=getattr(f, "target_name", "") or "",
                dependencies=tuple(getattr(f, "affected_item_keys", ()) or ()),
            )
            for f in plan.scoped_findings
        ]

        plan_status = rendered.report.get("plan_status", "PARTIAL")
        if not rendered.commands and not ready_keys:
            status = ConversionStatus.NEEDS_INPUT if any(m.required and m.status != "resolved" for m in mapping_fields) else ConversionStatus.BLOCKED
        elif plan_status == "READY":
            status = ConversionStatus.READY
        elif plan_status == "READY_NO_CHANGES":
            status = ConversionStatus.NO_CHANGES
        else:
            status = ConversionStatus.PARTIAL

        effective = (
            [{**asdict(r), "identity": list(r.identity)} for r in transformations.effective_values if r.identity[0] == parsed.source_scope]
            if scope == "full"
            else []
        )
        return AssembledOutput(
            status=status,
            commands=tuple(rendered.commands),
            items=tuple(items),
            mappings=tuple(mapping_fields),
            diagnostics=tuple(diagnostics),
            report={
                **rendered.report,
                "target_proposals": list(proposals),
                "effective_values": effective,
            },
            is_partial=status is not ConversionStatus.READY,
        )


__all__ = ["CAPABILITIES", "PaloAltoToFortiGateProvider"]
