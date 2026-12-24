"""Independent Cisco ASA to Cisco FMC / FTD planning."""

from dataclasses import replace

from .design.proposals import propose_new_target
from .models import ASAFtdFinding, ASAFtdMigrationPlan, ASAFtdPlanItem
from .options import ASAFtdMigrationOptions
from .plan_dependencies import validate_plan
from .planning.acp import plan_access_rules, plan_new_acp
from .planning.naming import DeterministicNamingRegistry, item_key
from .planning.nat import plan_nat_policy_and_rules
from .planning.objects import plan_addresses
from .planning.services import plan_services
from .planning.source_scope import resolve_source_scope
from .planning.zones import plan_zones
from .requirements import build_mapping_requirements


class CiscoASAToCiscoFTDPlanner:
    source_vendor = "cisco_asa"
    target_vendor = "cisco_ftd"

    def plan(self, source, derived, options=None, *, source_inventory=(), unsupported_items=()):
        parsed = propose_new_target(
            source,
            options if isinstance(options, ASAFtdMigrationOptions) else ASAFtdMigrationOptions(**(options or {})),
        )
        decisions = build_mapping_requirements(source, parsed)
        scoped, scope_finding = resolve_source_scope(source, parsed.source_context)
        if scoped is None:
            return ASAFtdMigrationPlan(
                parsed.source_context,
                parsed.to_dict(),
                (),
                decisions,
                (scope_finding,) if scope_finding else (),
            )

        context_blockers: list[str] = []
        if parsed.fmc_api_version != "7.7.0":
            context_blockers.append("FMC_API_VERSION_MUST_BE_7_7_0")
        if not parsed.domain_id:
            context_blockers.append("EXPLICIT_FMC_DOMAIN_UUID_REQUIRED")
        if not parsed.manager_target:
            context_blockers.append("EXPLICIT_FMC_MANAGER_REQUIRED")
        if parsed.target_mode == "new" and not parsed.policy_name:
            context_blockers.append("NEW_POLICY_NAME_REQUIRED")

        domain_id = parsed.domain_id or "UNRESOLVED_DOMAIN_UUID"
        naming = DeterministicNamingRegistry()

        zones = plan_zones(scoped, naming, parsed, domain_id)
        addresses = plan_addresses(scoped, naming, domain_id)
        services = plan_services(scoped, naming, domain_id)

        object_items = [*zones.items, *addresses.items, *services.items]
        object_items = [
            replace(row, blockers=tuple(dict.fromkeys((*row.blockers, *context_blockers))))
            for row in object_items
        ]

        acp_items = (
            plan_new_acp(scoped.scope_label, parsed, domain_id, tuple(context_blockers))
            if parsed.target_mode == "new"
            else []
        )
        policy_items, policy_findings = plan_access_rules(
            scoped,
            naming,
            addresses,
            services,
            zones,
            parsed,
            domain_id,
            tuple(context_blockers),
        )
        nat_items = plan_nat_policy_and_rules(
            scoped,
            derived,
            naming,
            addresses,
            zones,
            parsed,
            domain_id,
            tuple(context_blockers),
        )

        manual_items: list[ASAFtdPlanItem] = []
        for idx, route in enumerate(scoped.static_routes):
            route_name = f"{getattr(route, 'interface', '') or 'if'}_{getattr(route, 'destination', '')}/{getattr(route, 'mask', '')}"
            manual_items.append(
                ASAFtdPlanItem(
                    key=item_key(scoped.scope_label, "static_route", f"{idx}:{route_name}"),
                    family="static_route",
                    source_scope=scoped.scope_label,
                    source_name=route_name,
                    target_name=route_name,
                    blockers=("FTD_ROUTING_AND_DEVICE_ASSIGNMENT_REQUIRED",),
                    source_order=idx,
                    source_path="route",
                    source_kind="CiscoStaticRoute",
                )
            )

        rows = [*object_items, *acp_items, *policy_items, *nat_items, *manual_items]
        findings: list[ASAFtdFinding] = [
            ASAFtdFinding(
                code="OFFLINE_FMC_SPEC_ONLY",
                severity="info",
                message="FMC REST requests are exported for offline execution. Interface assignment and deployment remain manual.",
                blocking=False,
            ),
            *policy_findings,
        ]

        if getattr(source, "parse_errors", ()):
            rows = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_PARSE_ERRORS")))) for row in rows]
            findings.append(
                ASAFtdFinding(
                    code="SOURCE_PARSE_ERRORS",
                    severity="error",
                    message="Resolve Cisco ASA source parse errors before approval.",
                    blocking=True,
                )
            )

        if parsed.target_mode == "existing":
            findings.append(
                ASAFtdFinding(
                    code="EXISTING_TARGET_INSERTION_UNSUPPORTED",
                    severity="info",
                    message="Existing snapshots support exact object comparison; existing policy placement remains blocked.",
                    blocking=False,
                )
            )

        return validate_plan(
            ASAFtdMigrationPlan(
                scoped.scope_label,
                parsed.to_dict(),
                tuple(rows),
                decisions,
                tuple(findings),
            )
        )
