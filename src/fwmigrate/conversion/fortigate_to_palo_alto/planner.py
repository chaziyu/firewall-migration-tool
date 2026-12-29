"""FortiGate to Palo Alto migration planner."""

from fwmigrate.vendors.fortigate.model._collections import COLLECTION_DOMAINS, collection_at
from typing import Any
from .planning.addresses import explicit_all_vdoms, plan_addresses
from .planning.dhcp import plan_dhcp
from .planning.nat import plan_nat
from .planning.interfaces import plan_interfaces
from .planning.management_profiles import plan_management_profiles
from .planning.policies import plan_policies
from .planning.routing import plan_routes
from .planning.schedules import plan_schedules
from .planning.services import plan_services
from .planning.topology import plan_topology
from .planning.vpn import attach_vpn_interfaces, plan_site_to_site_vpn
from .vpn_retirement import apply_vpn_retirement
from .requirements import build_mapping_requirements
from .models import MigrationIssue, MigrationSourceRef, PANMigrationPlan, PANMigrationStatus
from fwmigrate.vendors.fortigate.relationships.references.models import owned_vdom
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
        if scope in {'services', 'objects', 'addresses'}:
            services, service_groups = (plan_services(derived, options, source)
                                        if scope != 'addresses' else ((), ()))
            addresses, groups, issues = (plan_addresses(source, options, derived, include_vips=False)
                                         if scope != 'services' else ((), (), ()))
            return PANMigrationPlan(addresses=addresses, address_groups=groups, issues=issues,
                                    services=services, service_groups=service_groups)
        addresses, groups, issues = plan_addresses(source, options, derived)
        managed_switch_topology = getattr(derived, "managed_switch_topology", None)
        switch_issues = tuple(
            MigrationIssue(
                code=finding.code,
                message=finding.message,
                source=MigrationSourceRef(
                    source_vdom=finding.vdom,
                    source_kind="managed_switch_port",
                    source_name=f"{finding.switch_id}/{finding.port_name}",
                ),
            )
            for finding in getattr(managed_switch_topology, "findings", ())
        )
        issues = (*issues, *switch_issues)
        services, service_groups = plan_services(derived, options, source)
        schedules = plan_schedules(source, options)
        interfaces = plan_interfaces(source, options)
        management_profiles = plan_management_profiles(source, options)
        requirements = kwargs.get("requirements")
        if requirements is None:
            requirements = build_mapping_requirements(source, derived, include_configuration=include_configuration)
        zones = plan_topology(source, derived, options, requirements["required_zone_keys"],
                              include_configuration=kwargs.get("include_interface_zones", include_configuration))
        routes = plan_routes(source, options, derived)
        dhcp_servers = plan_dhcp(source, options, derived)
        explicit_all = explicit_all_vdoms(source)
        policies = plan_policies(source, options, derived, explicit_all=explicit_all)
        nat_rules = plan_nat(source, derived, options, explicit_all=explicit_all,
                             source_inventory=kwargs.get("source_inventory"))
        vpn = plan_site_to_site_vpn(source, derived, options, topology_context=interfaces)
        plan = PANMigrationPlan(
            management_profiles=management_profiles,
            addresses=addresses,
            address_groups=groups,
            services=services,
            service_groups=service_groups,
            schedules=schedules,
            interfaces=interfaces,
            zones=zones,
            static_routes=routes,
            dhcp_servers=dhcp_servers,
            security_rules=policies,
            nat_rules=nat_rules,
            ike_crypto_profiles=vpn.ike_crypto_profiles,
            ipsec_crypto_profiles=vpn.ipsec_crypto_profiles,
            ike_gateways=vpn.ike_gateways,
            ipsec_tunnels=vpn.ipsec_tunnels,
            issues=(*issues, *vpn.issues),
        )
        return apply_vpn_retirement(attach_vpn_interfaces(plan, source, options), source, derived)
