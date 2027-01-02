"""Directional PAN-OS to FortiOS planner."""
from dataclasses import replace

from .models import FGMigrationPlan, FGPlannedItem, digest
from .options import FGMigrationOptions
from .planning.context import PlanningContext
from .planning.source_findings import classify_extraction_findings
from .planning.source_scope import select_source_scope
from .planning.objects import plan_addresses, plan_services, plan_schedules
from .planning.topology import plan_interfaces, plan_zones, plan_routes
from .planning.vpn import plan_vpn
from .planning.policies import plan_default_policies, plan_policies
from .planning.nat import link_nat_and_policies, plan_nat
from .recommendations.support_guidance import manual_inventory
from .target.profile import profile_findings
from fwmigrate.vendors.palo_alto.model.common.scope import pan_scope_identity


INDEPENDENT_FAMILIES = frozenset({"address", "address_group", "service", "service_group", "schedule", "manual"})
PLANNING_SCOPES = frozenset({"full", "addresses", "services", "objects"})


def _scope_topology_blockers(items, issues, scope):
    global_issues = []
    for issue in issues:
        if (issue.category not in {"interface-topology", "interface-import"} or issue.source_scope is None
                or issue.source_scope.kind not in {"device", "vsys"}):
            global_issues.append(issue)
            continue
        issue_scope = pan_scope_identity(issue.source_scope)
        reason = "Source topology: " + issue.message
        device = issue.source_scope.device_serial or issue.source_scope.device_name
        if not device:
            global_issues.append(issue)
            continue
        same_device = device == (scope.device_serial or scope.device_name)
        relevant = same_device and (issue.source_scope.kind == "device" or issue_scope == pan_scope_identity(scope))
        affected = {item.key for item in items if relevant and item.family == "interface"
                    and item.source_name == issue.source_name and item.source_scope == issue_scope}
        if relevant:
            # Unmapped topology cannot prove a traffic slice safe; independent objects remain reviewable.
            items = [replace(item, reasons=tuple(dict.fromkeys((*item.reasons, reason))))
                     if item.key in affected or (not affected and item.family not in INDEPENDENT_FAMILIES) else item for item in items]
        if not affected:
            key = "source-topology:" + digest((issue_scope, issue.source_name, issue.message))
            if not any(item.key == key for item in items):
                items.append(FGPlannedItem(key, "manual", issue_scope, issue.source_name or "Source topology", "",
                    "source_topology", "", "", reasons=(reason,), disposition="BLOCK"))
    return items, global_issues


class PaloAltoToFortiGatePlanner:
    source_vendor = "palo_alto"
    target_vendor = "fortigate"

    def plan(self, analysis, options=None, **kwargs):
        source = analysis.config
        relationships = analysis.relationships
        transformations = analysis.transformations
        planning_scope = kwargs.pop("planning_scope", "full")
        if kwargs or planning_scope not in PLANNING_SCOPES:
            raise ValueError("Invalid PAN-OS planning scope")
        if not isinstance(options, FGMigrationOptions):
            options = FGMigrationOptions(**(options or {}))
        scope, scope_findings = select_source_scope(source, options)
        findings = scope_findings + profile_findings(options)
        if scope is None:
            return FGMigrationPlan(tuple(manual_inventory(source, ())), findings)
        ctx = PlanningContext(source, relationships, transformations, options, scope, planning_scope=planning_scope)
        items = []
        if planning_scope in {"full", "addresses", "objects"}:
            items.extend(plan_addresses(ctx))
        if planning_scope in {"full", "services", "objects"}:
            items.extend(plan_services(ctx))
        consumed_vpn_sources = ()
        if planning_scope == "full":
            interfaces = plan_interfaces(ctx)
            vpn_items, tunnel_to_phase1, consumed_vpn_sources = plan_vpn(ctx, interfaces)
            zones = plan_zones(ctx, interfaces, tunnel_to_phase1=tunnel_to_phase1)
            items.extend((*plan_schedules(ctx), *interfaces, *vpn_items, *zones,
                          *plan_routes(ctx, interfaces, tunnel_to_phase1=tunnel_to_phase1)))
            nat = plan_nat(ctx)
            policies = link_nat_and_policies(ctx, nat, plan_policies(ctx))
            items.extend((*nat, *policies))
        else:
            policies, zones = (), ()
        items.extend((*ctx.predefined_services.values(), *ctx.dnat_services.values()))
        if policies:
            if options.profile.get("intrazone_fallback") == "generate":
                items.extend(plan_default_policies(ctx, zones, policies, start_index=len(policies) + 1))
            else:
                items.append(FGPlannedItem("default-behavior:" + options.source_scope, "manual", options.source_scope,
                    "Default security and intrazone behavior", "", "default_behavior", options.vdom, "",
                    reasons=("Default security and intrazone equivalence remains manual; generated zones explicitly deny intrazone traffic.",), disposition="BLOCK"))
        if planning_scope == "full":
            items.extend(manual_inventory(source, items, extra_represented=consumed_vpn_sources))
        items, global_issues = _scope_topology_blockers(items, relationships.relationship_issues, scope)
        if planning_scope != "full":
            items = [item for item in items if item.family != "manual"]
        extraction_findings = classify_extraction_findings(source.extraction_issues, items, scope)
        findings = tuple(dict.fromkeys((*findings, *(f.message for f in extraction_findings if f.scope == "GLOBAL_FATAL"))))
        if global_issues:
            reason = "Source extraction or topology is incomplete; correct the source before executable conversion."
            items = [replace(item, reasons=tuple(dict.fromkeys((*item.reasons, reason))))
                     if item.family not in INDEPENDENT_FAMILIES else item for item in items]
            items.append(FGPlannedItem("source-global-issues:" + options.source_scope, "manual", options.source_scope,
                "Source topology", "", "source_topology", "", "", reasons=(reason,), disposition="BLOCK"))
        if planning_scope == "full" and source.unknown_paths:
            items.append(FGPlannedItem("source-unknown-paths:" + options.source_scope, "manual", options.source_scope,
                "Unparsed PAN-OS XML paths", "", "source_unknown_paths", "", "",
                reasons=(f"{len(source.unknown_paths)} unparsed PAN-OS XML path(s) require manual review.",), disposition="BLOCK"))
        return FGMigrationPlan(tuple(items), findings, scoped_findings=extraction_findings)
