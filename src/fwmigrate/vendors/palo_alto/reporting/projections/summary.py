"""Canonical summary projection shared by Web and Excel renderers."""

from __future__ import annotations

from typing import Any

from ..common.metadata import extract_report_metadata


def project_summary(context) -> dict[str, Any]:
    """Produce a single consistent summary dict from PANReportContext."""
    metadata = extract_report_metadata(context)
    config = context.config
    route_count = sum(len(router.static_routes or ()) for router in config.routing.virtual_routers)
    route_count += sum(
        len(vrf.static_routes or ())
        for router in config.routing.logical_routers
        for vrf in router.vrfs or ()
    )
    counts = {
        "tag": len(config.objects.tags),
        "address": len(config.objects.addresses),
        "address-group": len(config.objects.address_groups),
        "service": len(config.objects.services),
        "service-group": len(config.objects.service_groups),
        "schedule": len(config.objects.schedules),
        "security_rule": len(config.firewall.security_rules),
        "default_security_rule": len(config.firewall.default_security_rules),
        "interface": len(config.network.interfaces),
        "interface-unit": len(config.network.interface_units),
        "interface-import": len(config.network.interface_imports),
        "nat": len(config.nat.rules),
        "zone": len(config.network.zones),
        "route": route_count,
        "virtual-router": len(config.routing.virtual_routers),
        "logical-router": len(config.routing.logical_routers),
        "vulnerability-profile": len(config.security.vulnerability_profiles),
        "security-profile-group": len(config.security.security_profile_groups),
        "dhcp-server": len(config.network.dhcp_servers),
        "sdwan-interface-profile": len(config.network.sdwan_interface_profiles),
        "sdwan-path-quality-profile": len(config.network.sdwan_path_quality_profiles),
        "sdwan-traffic-distribution-profile": len(config.network.sdwan_traffic_distribution_profiles),
        "sdwan-saas-quality-profile": len(config.network.sdwan_saas_quality_profiles),
        "sdwan-error-correction-profile": len(config.network.sdwan_error_correction_profiles),
        "sdwan-rule": len(config.network.sdwan_rules),
        "administrator": len(config.system.administrators),
        "admin-role": len(config.system.admin_roles),
        "ike-gateway": len(config.vpn.ike_gateways),
        "ipsec-tunnel": len(config.vpn.ipsec_tunnels),
        "ike-crypto-profile": len(config.vpn.ike_crypto_profiles),
        "ipsec-crypto-profile": len(config.vpn.ipsec_crypto_profiles),
        "globalprotect-portal": len(config.vpn.globalprotect_portals),
        "globalprotect-gateway": len(config.vpn.globalprotect_gateways),
        "local-user": len(config.identity.local_users),
        "local-user-group": len(config.identity.local_user_groups),
        "group-mapping": len(config.identity.group_mappings),
        "qos-rule": len(config.firewall.qos_rules),
        "pbf-rule": len(config.routing.pbf_rules),
        "decryption-rule": len(config.firewall.decryption_rules),
        "tunnel-inspect-rule": len(config.firewall.tunnel_inspect_rules),
        "app-override-rule": len(config.firewall.app_override_rules),
        "authentication-rule": len(config.firewall.authentication_rules),
        "dos-rule": len(config.firewall.dos_rules),
        "application-group": len(config.objects.application_groups),
        "region": len(config.objects.regions),
        "dynamic-user-group": len(config.identity.dynamic_user_groups),
        "external-list": len(config.objects.external_lists),
        "antivirus-profile": len(config.security.antivirus_profiles),
        "anti-spyware-profile": len(config.security.anti_spyware_profiles),
        "url-filtering-profile": len(config.security.url_filtering_profiles),
        "file-blocking-profile": len(config.security.file_blocking_profiles),
        "wildfire-profile": len(config.security.wildfire_profiles),
        "data-filtering-profile": len(config.security.data_filtering_profiles),
        "dos-protection-profile": len(config.security.dos_protection_profiles),
        "decryption-profile": len(config.security.decryption_profiles),
        "log-forwarding-profile": len(config.logging.log_forwarding_profiles),
        "authentication-profile": len(config.identity.authentication_profiles),
        "certificate": len(config.certificates.certificates),
        "ssl-tls-service-profile": len(config.certificates.ssl_tls_service_profiles),
    }
    return {
        **metadata,
        "counts": counts,
        "validation_errors": len(context.validation.errors),
        "validation_warnings": len(context.validation.warnings),
        "validation_infos": len(context.validation.infos),
        "unresolved_references": sum(
            item.status == "UNRESOLVED"
            for item in context.relationships.reference_resolutions
        ),
    }


__all__ = ["project_summary"]
