"""Shared pair-native planning units for standalone and capability execution."""

from ..models import MigrationIssue, MigrationSourceRef
from .addresses import explicit_all_vdoms, plan_addresses
from .dhcp import plan_dhcp
from .interfaces import plan_interfaces
from .management_profiles import plan_management_profiles
from .nat import plan_nat
from .policies import plan_policies
from .routing import plan_routes
from .schedules import plan_schedules
from .services import plan_services
from .topology import plan_topology
from .vpn import plan_site_to_site_vpn


def plan_unit(family, source, derived, options, *, scope="full", required_zone_keys=None,
              include_configuration=False, source_inventory=None, interfaces=()):
    """Return the native payload for one planning family."""
    if family == "addresses":
        addresses, groups, issues = plan_addresses(source, options, derived, include_vips=scope == "full")
        if scope == "full":
            topology = getattr(derived, "managed_switch_topology", None)
            issues = (*issues, *(MigrationIssue(
                code=finding.code, message=finding.message,
                source=MigrationSourceRef(source_vdom=finding.vdom, source_kind="managed_switch_port",
                                         source_name=f"{finding.switch_id}/{finding.port_name}"),
            ) for finding in getattr(topology, "findings", ())))
        return {"addresses": addresses, "address_groups": groups, "issues": issues}
    if family == "services":
        services, groups = plan_services(derived, options, source)
        return {"services": services, "service_groups": groups, "issues": ()}
    if family == "schedules":
        return {"schedules": plan_schedules(source, options), "issues": ()}
    if family == "topology":
        if required_zone_keys is None:
            raise ValueError("Topology planning requires mapping requirements")
        return {
            "interfaces": tuple(plan_interfaces(source, options)),
            "management_profiles": tuple(plan_management_profiles(source, options)),
            "zones": tuple(plan_topology(source, derived, options, required_zone_keys,
                                         include_configuration=include_configuration)),
            "target_zone_references": (), "issues": (),
        }
    if family == "routing":
        return {"static_routes": plan_routes(source, options, derived), "issues": ()}
    if family == "dhcp":
        return {"dhcp_servers": tuple(plan_dhcp(source, options, derived)), "issues": ()}
    if family == "policies":
        return {"security_rules": plan_policies(source, options, derived, explicit_all=explicit_all_vdoms(source)),
                "issues": ()}
    if family == "nat":
        return {"nat_rules": plan_nat(source, derived, options, explicit_all=explicit_all_vdoms(source),
                                      source_inventory=source_inventory), "issues": ()}
    if family == "vpn":
        vpn = plan_site_to_site_vpn(source, derived, options, topology_context=interfaces)
        return {"ike_crypto_profiles": vpn.ike_crypto_profiles, "ipsec_crypto_profiles": vpn.ipsec_crypto_profiles,
                "ike_gateways": vpn.ike_gateways, "ipsec_tunnels": vpn.ipsec_tunnels, "issues": vpn.issues}
    raise ValueError(f"Unknown FortiGate planning family: {family}")
