"""FortiGate to Palo Alto migration planner."""

from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from typing import Any
from .planning.assembly import assemble_plan
from .planning.pipeline import plan_unit
from .requirements import build_mapping_requirements
from .models import MigrationIssue, MigrationSourceRef, PANMigrationPlan, PANMigrationStatus
from fwmigrate.vendors.fortigate.relationships.references.scope import owned_vdom
from .options import PANMigrationOptions


class FortiGateToPaloAltoPlanner:
    source_vendor = "fortigate"
    target_vendor = "palo_alto"

    def plan(
        self,
        source: Any,
        derived: Any,
        options: PANMigrationOptions | dict[str, Any] | None = None,
        **kwargs: Any,
    ) -> PANMigrationPlan:
        """Build the supported portion of a pair-specific migration plan."""
        include_configuration = kwargs.get("include_configuration", False)
        if options is None:
            options = PANMigrationOptions()
        elif isinstance(options, dict):
            options = PANMigrationOptions(**options)
        scope = options.conversion_settings.get('planning_scope', 'full')
        # Pair planning requires an established VDOM for each source object.
        # Legacy planners use VDOM/name keys, so unknown ownership must stop
        # planning before those keys can be mistaken for root objects.
        collections = ("addresses", "address_groups")
        if scope != "addresses":
            collections += ("services", "service_groups")
        if scope == "services":
            collections = ("services", "service_groups")
        if scope not in {"services", "objects", "addresses"}:
            collections += ("interfaces", "zones", "firewall_policies", "central_snat_rules", "vips",
                            "vip_groups", "ip_pools", "static_routes", "dhcp_servers",
                            "schedule_groups", "one_time_schedules", "recurring_schedules",
                            "ipsec_phase1", "ipsec_phase2")
        scope_issues = tuple(
            MigrationIssue(
                "source_scope_unverified", "Source VDOM ownership is unverified; conversion is blocked.",
                PANMigrationStatus.UNSUPPORTED,
                MigrationSourceRef(source_kind=collection, source_name=str(
                    getattr(item, "name", None) or getattr(item, "policy_id", None)
                    or getattr(item, "seq_num", None) or getattr(item, "id", None) or "<unnamed>"
                )),
            )
            for collection in collections for item in collection_at(source, (COLLECTION_DOMAINS[collection], collection))
            if owned_vdom(item) is None
        )
        if scope_issues:
            return PANMigrationPlan(issues=scope_issues)
        families = {
            "addresses": ("addresses",),
            "services": ("services",),
            "objects": ("addresses", "services"),
            "full": ("addresses", "services", "schedules", "topology", "routing", "dhcp", "policies", "nat", "vpn"),
        }
        if scope not in families:
            raise ValueError(f"Unsupported planning scope: {scope}")
        requirements = kwargs.get("requirements")
        include_configuration = kwargs.get("include_configuration", False)
        if scope == "full" and requirements is None:
            requirements = build_mapping_requirements(source, derived, include_configuration=include_configuration)
        parts = {}
        for family in families[scope]:
            parts[family] = plan_unit(
                family, source, derived, options, scope=scope,
                required_zone_keys=requirements["required_zone_keys"] if requirements is not None else None,
                include_configuration=kwargs.get("include_interface_zones", include_configuration),
                source_inventory=kwargs.get("source_inventory"),
                interfaces=parts.get("topology", {}).get("interfaces", ()),
            )
        return assemble_plan(parts, source, derived, options, scope=scope)
