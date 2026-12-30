"""Single authoritative registry of PAN-OS report sections."""

from __future__ import annotations

from .models import PANReportSectionSpec
from .projections import (
    project_address_groups,
    project_addresses,
    project_administrators,
    project_certificates,
    project_findings,
    project_ike_gateways,
    project_interfaces,
    project_local_users,
    project_log_profiles,
    project_nat_rules,
    project_panorama_scopes,
    project_schedules,
    project_security_policies,
    project_security_profile_groups,
    project_services,
    project_source_inventory,
    project_static_routes,
    project_unresolved_references,
    project_vpn_tunnels,
    project_zones,
)

REPORT_SECTIONS: tuple[PANReportSectionSpec, ...] = (
    PANReportSectionSpec("addresses", "objects", project_addresses, web_key="addresses", excel_sheet="Addresses"),
    PANReportSectionSpec("address_groups", "objects", project_address_groups, web_key="address_groups", excel_sheet="Address Groups"),
    PANReportSectionSpec("services", "objects", project_services, web_key="services", excel_sheet="Services"),
    PANReportSectionSpec("schedules", "objects", project_schedules, web_key="schedules", excel_sheet="Schedules"),
    PANReportSectionSpec("security_policies", "firewall", project_security_policies, web_key="policies", excel_sheet="Security Policies"),
    PANReportSectionSpec("nat_rules", "nat", project_nat_rules, web_key="nat_rules", excel_sheet="NAT Rules"),
    PANReportSectionSpec("interfaces", "network", project_interfaces, web_key="interfaces", excel_sheet="Interfaces"),
    PANReportSectionSpec("zones", "network", project_zones, web_key="zones", excel_sheet="Zones"),
    PANReportSectionSpec("static_routes", "routing", project_static_routes, web_key="routes", excel_sheet="Static Routes"),
    PANReportSectionSpec("vpn_tunnels", "vpn", project_vpn_tunnels, web_key="ipsec_tunnels", excel_sheet="IPsec Tunnels"),
    PANReportSectionSpec("ike_gateways", "vpn", project_ike_gateways, web_key="ike_gateways", excel_sheet="IKE Gateways"),
    PANReportSectionSpec("security_profile_groups", "security", project_security_profile_groups, web_key="security_profile_groups", excel_sheet="Security Profile Groups"),
    PANReportSectionSpec("local_users", "identity", project_local_users, web_key="local_users", excel_sheet="Local Users"),
    PANReportSectionSpec("certificates", "certificates", project_certificates, web_key="certificates", excel_sheet="Certificates"),
    PANReportSectionSpec("log_profiles", "logging", project_log_profiles, web_key="log_forwarding_profiles", excel_sheet="Log Forwarding Profiles"),
    PANReportSectionSpec("administrators", "system", project_administrators, web_key="administrators", excel_sheet="Administrators"),
    PANReportSectionSpec("panorama_scopes", "panorama", project_panorama_scopes, web_key="scopes", excel_sheet="Panorama Hierarchy"),
    PANReportSectionSpec("findings", "diagnostics", project_findings, web_key="validation_issues", excel_sheet="Config Findings", deferred=False),
    PANReportSectionSpec("unresolved_references", "diagnostics", project_unresolved_references, web_key="unresolved_references", excel_sheet="Unresolved References"),
    PANReportSectionSpec("source_inventory", "diagnostics", project_source_inventory, web_key="source_inventory", excel_sheet="Source Inventory"),
)

REPORT_SECTIONS_BY_ID: dict[str, PANReportSectionSpec] = {
    spec.section_id: spec for spec in REPORT_SECTIONS
}


__all__ = ["REPORT_SECTIONS", "REPORT_SECTIONS_BY_ID"]
