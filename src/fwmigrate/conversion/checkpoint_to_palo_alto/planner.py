"""Independent Check Point R81 to Palo Alto PAN-OS 11.1 planner."""

from dataclasses import replace

from .design.proposals import propose_target_options
from .models import CPPANFinding, CPPANMigrationPlan
from .options import CPPANMigrationOptions
from .plan_dependencies import validate_plan
from .planning.naming import DeterministicNamingRegistry
from .planning.nat import plan_nat
from .planning.objects import plan_objects
from .planning.policies import plan_policies
from .planning.services import plan_services
from .planning.source_scope import resolve_source_scope
from .planning.topology import plan_topology
from .requirements import build_mapping_requirements


class CheckPointToPaloAltoPlanner:
    source_vendor = "checkpoint"
    target_vendor = "palo_alto"

    def plan(self, source, derived, options=None, **kwargs):
        parsed = propose_target_options(
            source,
            options if isinstance(options, CPPANMigrationOptions) else CPPANMigrationOptions(**(options or {})),
        )
        decisions = build_mapping_requirements(source, parsed)
        scoped, scope_finding = resolve_source_scope(source, parsed, derived)
        if scoped is None:
            return CPPANMigrationPlan(
                parsed.source_domain,
                parsed.to_dict(),
                (),
                decisions,
                (scope_finding,) if scope_finding else (),
            )

        naming = DeterministicNamingRegistry()
        topology = plan_topology(scoped, naming, parsed)
        objects = plan_objects(scoped, naming, parsed.target_vsys)
        services = plan_services(scoped, naming, parsed.target_vsys)
        policies = plan_policies(scoped, naming, objects, services, parsed.target_vsys)
        nat_items = plan_nat(scoped, naming, objects, parsed.target_vsys)

        # Do not emit traffic whose behavior depends on a partially translated NAT table.
        # DNAT remains blocked until the pair proves original/translated policy addresses and ingress.
        active_nat = [row for row in nat_items if row.family in {"nat", "vip"}]
        if any(row.blockers for row in active_nat):
            nat_items = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "NAT_RULEBASE_EQUIVALENCE_UNVERIFIED"))))
                         if row.family in {"nat", "vip", "ip_pool"} else row for row in nat_items]
        nat_keys = tuple(row.key for row in active_nat)
        policies = [replace(row, dependencies=tuple(dict.fromkeys((*row.dependencies, *nat_keys))))
                    if row.family == "policy" else row for row in policies]
        rows = [*topology.items, *objects.items, *services.items, *nat_items, *policies]
        findings: list[CPPANFinding] = [
            CPPANFinding(
                code="OFFLINE_PANOS_SET_ONLY",
                severity="info",
                message="PAN-OS 11.1 .set commands are exported for offline review; load and commit manually.",
                blocking=False,
            )
        ]

        if any(not diag.complete for diag in getattr(derived, "collection_incomplete", ()) or ()):
            rows = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_COLLECTION_INCOMPLETE")))) for row in rows]
            findings.append(
                CPPANFinding(
                    code="SOURCE_COLLECTION_INCOMPLETE",
                    severity="error",
                    message="Incomplete Check Point collection evidence must be resolved before approval.",
                    blocking=True,
                )
            )

        return validate_plan(
            CPPANMigrationPlan(
                scoped.scope_label,
                parsed.to_dict(),
                tuple(rows),
                decisions,
                tuple(findings),
            )
        )
