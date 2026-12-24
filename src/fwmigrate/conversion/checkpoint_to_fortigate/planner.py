"""Independent Check Point R81 to FortiOS 7.4.6 Central NAT planner."""

from dataclasses import replace

from .design.proposals import propose_target_options
from .models import CPFGFinding, CPFGMigrationPlan
from .options import CPFGMigrationOptions
from .plan_dependencies import validate_plan
from .planning.naming import DeterministicNamingRegistry
from .planning.nat import plan_nat
from .planning.objects import plan_objects
from .planning.policies import plan_policies
from .planning.services import plan_services
from .planning.source_scope import resolve_source_scope
from .planning.topology import plan_topology
from .requirements import build_mapping_requirements


class CheckPointToFortiGatePlanner:
    source_vendor = "checkpoint"
    target_vendor = "fortigate"

    def plan(self, source, derived, options=None, **kwargs):
        parsed = propose_target_options(
            source,
            options if isinstance(options, CPFGMigrationOptions) else CPFGMigrationOptions(**(options or {})),
        )
        decisions = build_mapping_requirements(source, parsed)
        scoped, scope_finding = resolve_source_scope(source, parsed, derived)
        if scoped is None:
            return CPFGMigrationPlan(
                parsed.source_domain,
                parsed.to_dict(),
                (),
                decisions,
                (scope_finding,) if scope_finding else (),
            )

        naming = DeterministicNamingRegistry()
        topology = plan_topology(scoped, naming, parsed)
        objects = plan_objects(scoped, naming, parsed.target_vdom)
        services = plan_services(scoped, naming, parsed.target_vdom)
        policies = plan_policies(scoped, naming, objects, services, parsed.target_vdom)
        nat_items = plan_nat(scoped, naming, objects, parsed.target_vdom)

        rows = [*topology.items, *objects.items, *services.items, *nat_items, *policies]
        findings: list[CPFGFinding] = [
            CPFGFinding(
                code="OFFLINE_FORTIGATE_CONF_ONLY",
                severity="info",
                message="FortiOS 7.4.6 Central NAT CLI commands are exported for offline review; apply manually.",
                blocking=False,
            )
        ]

        if any(not diag.complete for diag in getattr(derived, "collection_incomplete", ()) or ()):
            rows = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_COLLECTION_INCOMPLETE")))) for row in rows]
            findings.append(
                CPFGFinding(
                    code="SOURCE_COLLECTION_INCOMPLETE",
                    severity="error",
                    message="Incomplete Check Point collection evidence must be resolved before approval.",
                    blocking=True,
                )
            )

        return validate_plan(
            CPFGMigrationPlan(
                scoped.scope_label,
                parsed.to_dict(),
                tuple(rows),
                decisions,
                tuple(findings),
            )
        )
