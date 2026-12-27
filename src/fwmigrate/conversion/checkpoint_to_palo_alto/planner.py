"""Independent Check Point R81 to Palo Alto PAN-OS 11.1 planner."""

from dataclasses import replace

from ..checkpoint_source_scope import propose_source_options as propose_target_options
from .models import CPPANFinding, CPPANMigrationPlan, CPPANPlanItem
from .options import CPPANMigrationOptions
from .plan_dependencies import validate_plan
from .planning.naming import DeterministicNamingRegistry, item_key
from .planning.nat import plan_nat
from .planning.objects import plan_objects
from .planning.policies import plan_policies
from .planning.services import plan_services
from ..checkpoint_source_scope import _domain_aliases, available_domains, resolve_source_scope
from .planning.topology import plan_topology
from .requirements import build_mapping_requirements, topology_mapping_requirements
from ..checkpoint_ordered_layers import flatten_ordered_layers, LayerProofError, bind_ipv4_wildcard


class CheckPointToPaloAltoPlanner:
    source_vendor = "checkpoint"
    target_vendor = "palo_alto"

    def plan(self, source, derived, options=None, *, planning_scope="full"):
        if planning_scope not in {"full", "addresses", "services", "objects"}:
            raise ValueError("Unsupported Check Point planning scope")
        aliases = _domain_aliases(source)
        domains = available_domains(source, aliases=aliases)
        parsed = propose_target_options(
            source,
            options if isinstance(options, CPPANMigrationOptions) else CPPANMigrationOptions(**(options or {})),
            planning_scope=planning_scope, domains=domains, aliases=aliases,
        )
        decisions = build_mapping_requirements(source, parsed, planning_scope=planning_scope, domains=domains, aliases=aliases)
        scoped, scope_finding = resolve_source_scope(source, parsed, derived, finding_type=CPPANFinding, planning_scope=planning_scope, domains=domains, aliases=aliases)
        if scoped is None:
            return CPPANMigrationPlan(
                parsed.source_domain,
                parsed.to_dict(),
                (),
                decisions,
                (scope_finding,) if scope_finding else (),
            )

        naming = DeterministicNamingRegistry()
        topology = plan_topology(scoped, naming, parsed) if planning_scope == "full" else None
        if topology:
            decisions = (*decisions, *topology_mapping_requirements(scoped, parsed, topology))
        objects = plan_objects(scoped, naming, parsed.target_vsys) if planning_scope != "services" else None
        services = plan_services(scoped, naming, parsed.target_vsys) if planning_scope != "addresses" else None
        if planning_scope != "full":
            rows = [*(objects.items if objects else ()), *(services.items if services else ())]
            findings = []
            if any(not diag.complete for diag in getattr(derived, "collection_incomplete", ()) or ()):
                rows = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_COLLECTION_INCOMPLETE")))) for row in rows]
                findings.append(CPPANFinding("SOURCE_COLLECTION_INCOMPLETE", "error",
                    "Incomplete Check Point collection evidence must be resolved before generation.", blocking=True))
            return validate_plan(CPPANMigrationPlan(scoped.scope_label, parsed.to_dict(), tuple(rows), decisions, tuple(findings)))

        policy_scope = scoped
        flattened = False
        if (len(scoped.access_layers) > 1 or scoped.inline_links) and not scoped.traffic_blockers:
            try:
                effective = flatten_ordered_layers(scoped, objects, services)
                # Any in the proved model is IPv4 only; do not generate an
                # unrestricted IPv6 allow as a side effect of flattening.
                uid = "cp-generated-layer-ipv4-wildcard"
                if uid in objects.by_uid:
                    raise LayerProofError("LAYER_GENERATED_WILDCARD_IDENTITY_CONFLICT")
                key = item_key(scoped.scope_label, "generated_layer_address", uid)
                name = naming.allocate("address", uid, "cp-layer-ipv4-any", fallback="addr")
                wildcard = CPPANPlanItem(key=key, family="address", section="address",
                    source_scope=scoped.scope_label, source_name="Generated IPv4 wildcard",
                    target_name=name, target_vsys=parsed.target_vsys,
                    settings=(("ip-netmask", "0.0.0.0/0"),),
                    set_paths=(("address", name, "ip-netmask", "0.0.0.0/0"),),
                    source_path="ordered-layers/ipv4-domain", source_kind="CPOrderedLayerAddress")
                bind_ipv4_wildcard(effective, uid)
                objects.items.append(wildcard)
                objects.by_uid[uid] = wildcard
                policy_scope = replace(scoped, access_rules=effective)
                flattened = True
            except LayerProofError as exc:
                scoped = replace(scoped, traffic_blockers=(*scoped.traffic_blockers, str(exc)))
                policy_scope = scoped
        policies = plan_policies(policy_scope, naming, objects, services, parsed.target_vsys)
        if flattened:
            policies = [replace(row, source_kind="CPOrderedLayerBranch",
                set_paths=(*row.set_paths, ("security-rule", row.target_name, "log-start", "no"),
                           ("security-rule", row.target_name, "log-end", "no")) if not row.blockers else row.set_paths)
                for row in policies]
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
        # Keep omitted source families visible; traffic prerequisites are explicit.
        # PAN-OS permits intrazone traffic by default. Explicitly preserve
        # verified source Drop cleanup; bind it to all active security rules.
        if not scoped.traffic_blockers:
            cleanup_key = item_key(scoped.scope_label, "policy", "verified-drop-cleanup")
            cleanup = CPPANPlanItem(cleanup_key, "policy", "security-rule", scoped.scope_label,
                "Verified implicit Drop cleanup", "intrazone-default", parsed.target_vsys,
                set_paths=(("rulebase", "default-security-rules", "rules", "intrazone-default", "action", "drop"),
                           ("rulebase", "default-security-rules", "rules", "interzone-default", "action", "drop")),
                dependencies=nat_keys, source_order=-1, source_path="access-layer/implicit-cleanup",
                source_kind="CPAccessLayerCleanup")
            policies = [cleanup, *(replace(row, dependencies=tuple(dict.fromkeys((*row.dependencies, cleanup_key))))
                                    if row.family == "policy" else row for row in policies)]
        rows = [*topology.items, *objects.items, *services.items, *nat_items, *policies]
        findings: list[CPPANFinding] = [
            CPPANFinding(
                code="OFFLINE_PANOS_SET_ONLY",
                severity="info",
                message="PAN-OS 11.1 .set commands are exported for offline review; load and commit manually.",
                blocking=False,
            )
        ]

        if flattened:
            findings.append(CPPANFinding("ORDERED_LAYER_FLATTENED", "info",
                f"{len(scoped.access_layers)} ordered and {len(scoped.inline_links)} inline layers compiled into {len(policies)} flat policy entries. "
                "Layer match/cleanup behavior is preserved within the restricted model; validate device behavior.",
                blocking=False))
        if scoped.traffic_blockers:
            findings.append(CPPANFinding("EFFECTIVE_TRAFFIC_SCOPE_BLOCKED", "error",
                "; ".join(scoped.traffic_blockers), blocking=True))
        if scoped.excluded_rules:
            findings.append(CPPANFinding("GATEWAY_RULES_EXCLUDED", "info",
                f"{scoped.excluded_rules} rules verified not applicable to the selected gateway.",
                blocking=False))
        for family, count in scoped.unsupported_families:
            findings.append(CPPANFinding("SOURCE_FAMILY_MANUAL_REVIEW", "warning",
                f"{family}: {count} source records have no executable conversion coverage in this pair.",
                source_path=family, blocking=False))

        if any(not diag.complete for diag in getattr(derived, "collection_incomplete", ()) or ()):
            rows = [replace(row, blockers=tuple(dict.fromkeys((*row.blockers, "SOURCE_COLLECTION_INCOMPLETE")))) for row in rows]
            findings.append(
                CPPANFinding(
                    code="SOURCE_COLLECTION_INCOMPLETE",
                    severity="error",
                    message="Incomplete Check Point collection evidence must be resolved before generation.",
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
