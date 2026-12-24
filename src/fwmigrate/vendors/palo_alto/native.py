"""PAN-OS read-only reporting views and compatibility exports."""

from __future__ import annotations

from .source_builder import build_panos_config
from .model.source import PANOSConfig
from .source_model import (
    PANOSDerivedViews,
    pan_scope_identity,
)
from .xml_loader import load_pan_source
from .relationships import build_policy_order, build_reference_index, build_scope_hierarchy
from .relationships.policy_order import build_nat_order
from .relationships.topology import build_topology_relationships
from .relationships.topology import PANRelationshipIssue
from .relationships.references import resolve_references
from .transform.nat import transform_nat
from .transform.effective_values import derive_effective_values
from .validation import validate_panos_config


def build_derived_views(config: PANOSConfig) -> PANOSDerivedViews:
    static_routes = tuple(
        route
        for router in config.virtual_routers
        for route in router.static_routes or ()
    ) + tuple(
        route
        for router in config.logical_routers
        for vrf in router.vrfs or ()
        for route in vrf.static_routes or ()
    )
    counts = {
        "tag": len(config.tags),
        "address": len(config.addresses),
        "address-group": len(config.address_groups),
        "service": len(config.services),
        "service-group": len(config.service_groups),
        "schedule": len(config.schedules),
        "security_rule": len(config.security_rules),
        "default_security_rule": len(config.default_security_rules),
        "interface": len(config.interfaces),
        "interface-unit": len(config.interface_units),
        "interface-import": len(config.interface_imports),
        "nat": len(config.nat_rules),
        "zone": len(config.zones),
        "route": len(static_routes),
        "virtual-router": len(config.virtual_routers),
        "logical-router": len(config.logical_routers),
        "vulnerability-profile": len(config.vulnerability_profiles),
        "security-profile-group": len(config.security_profile_groups),
        "dhcp-server": len(config.dhcp_servers),
        "sdwan-interface-profile": len(config.sdwan_interface_profiles),
        "sdwan-path-quality-profile": len(config.sdwan_path_quality_profiles),
        "sdwan-traffic-distribution-profile": len(config.sdwan_traffic_distribution_profiles),
        "sdwan-saas-quality-profile": len(config.sdwan_saas_quality_profiles),
        "sdwan-error-correction-profile": len(config.sdwan_error_correction_profiles),
        "sdwan-rule": len(config.sdwan_rules),
        "administrator": len(config.administrators), "admin-role": len(config.admin_roles),
        "ike-gateway": len(config.ike_gateways), "ike-crypto-profile": len(config.ike_crypto_profiles),
        "ipsec-crypto-profile": len(config.ipsec_crypto_profiles), "ipsec-tunnel": len(config.ipsec_tunnels),
        "globalprotect-portal": len(config.globalprotect_portals), "globalprotect-gateway": len(config.globalprotect_gateways),
        "local-user": len(config.local_users), "local-user-group": len(config.local_user_groups),
        "group-mapping": len(config.group_mappings),
        "qos-rule": len(config.qos_rules), "pbf-rule": len(config.pbf_rules),
        "decryption-rule": len(config.decryption_rules), "tunnel-inspect-rule": len(config.tunnel_inspect_rules),
        "app-override-rule": len(config.app_override_rules), "authentication-rule": len(config.authentication_rules),
        "dos-rule": len(config.dos_rules),
        "application-group": len(config.application_groups), "region": len(config.regions),
        "dynamic-user-group": len(config.dynamic_user_groups), "external-list": len(config.external_lists),
        "antivirus-profile": len(config.antivirus_profiles), "anti-spyware-profile": len(config.anti_spyware_profiles),
        "url-filtering-profile": len(config.url_filtering_profiles), "file-blocking-profile": len(config.file_blocking_profiles),
        "wildfire-profile": len(config.wildfire_profiles), "data-filtering-profile": len(config.data_filtering_profiles),
        "dos-protection-profile": len(config.dos_protection_profiles), "decryption-profile": len(config.decryption_profiles),
        "log-forwarding-profile": len(config.log_forwarding_profiles),
        "authentication-profile": len(config.authentication_profiles),
        "certificate": len(config.certificates), "ssl-tls-service-profile": len(config.ssl_tls_service_profiles),
    }
    hierarchy = build_scope_hierarchy(config.scopes)
    index = build_reference_index(config)
    resolutions, shadowing = resolve_references(config, index)
    topology, topology_relationships = build_topology_relationships(config, index)
    policy_order = build_policy_order(config, hierarchy)
    scopes = {pan_scope_identity(scope): scope for scope in config.scopes}
    relationship_issues = [PANRelationshipIssue("scope", message) for message in hierarchy.issues]
    for item in topology:
        scope = scopes.get(item.scope)
        for message in item.issues:
            relationship_issues.append(PANRelationshipIssue(
                "interface-import" if message == "import of missing interface" else "interface-topology",
                "imported interface was not found in device network configuration" if message == "import of missing interface" else message,
                item.interface, scope, scope if message == "import of missing interface" else None,
                "interfaces" if message == "import of missing interface" else None,
            ))
    return PANOSDerivedViews(
        counts=counts,
        scope_identities=tuple(pan_scope_identity(scope) for scope in config.scopes),
        unresolved_references=tuple(f"{item.owner_name}.{item.owner_field}: {item.reference_name}" for item in resolutions if item.status == "UNRESOLVED"),
        scope_hierarchy=hierarchy,
        reference_index=index,
        reference_resolutions=resolutions,
        shadowing=shadowing,
        interface_topology=topology,
        topology_relationships=topology_relationships,
        static_routes=static_routes,
        policy_order=policy_order,
        nat=transform_nat(config.nat_rules),
        nat_order=build_nat_order(config, hierarchy),
        relationship_issues=tuple(relationship_issues),
        effective_values=derive_effective_values(config),
    )


__all__ = ["build_derived_views", "build_panos_config", "load_pan_source", "validate_panos_config"]
