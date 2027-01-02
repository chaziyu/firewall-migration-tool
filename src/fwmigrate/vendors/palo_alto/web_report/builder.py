from __future__ import annotations

from collections import defaultdict
from functools import partial
from typing import Any

from fwmigrate.analysis.maintenance.lifecycle import evaluate_paloalto_lifecycle
from fwmigrate.source_reporting.address_presentation import (
    address_object_id,
)
from fwmigrate.source_reporting.lifecycle import build_paloalto_lifecycle_card

from ..identity import source_identity
from ..source_report import PaloAltoSourceResult
from ..vpn_inspector import build_paloalto_vpn_inspector
from .network import build_network_rows
from .network import (
    source_rows_with_relationships as _section_source_rows_with_relationships,
)
from .objects import build_address_rows, build_group_service_rows
from .objects import build_inventory_rows as _section_build_inventory_rows
from .policies import build_nat_rows
from .policies import build_policy_rows as _section_build_policy_rows
from .policies import rule_rows as _section_rule_rows
from .scopes import _scope_id
from .scopes import scope_fields as _section_scope_fields
from .shared import _PREVIEW_RECORD_LIMIT, _jsonable
from .shared import review as _section_review
from .shared import source_row as _section_source_row
from .system import vulnerability_rows as _section_vulnerability_rows


def build_panos_preview(
    analysis: PaloAltoSourceResult,
    *,
    defer_details: bool = False,
    detail_section: str | None = None,
) -> dict[str, Any]:
    if detail_section == "unresolved_references":
        # Keep legacy Diagnostics rows and the structured reference evidence
        # available through the same on-demand request.
        return {
            "rows": [
                f"{item.owner_name}.{item.owner_field}: {item.reference_name}"
                for item in analysis.relationships.reference_resolutions
                if item.status == "UNRESOLVED"
            ],
            "unresolved_references": [
                _jsonable(item)
                for item in analysis.relationships.reference_resolutions
                if item.status != "RESOLVED"
            ],
        }

    config = analysis.config
    records = config.source_inventory
    identity_reviews = defaultdict(list)
    reviews: dict[tuple[str, str | None, str | None], list[str]] = defaultdict(list)
    review_fallbacks: dict[tuple[str, str | None], list[str]] = defaultdict(list)
    for issue in analysis.validation.issues:
        scope_id = _scope_id(issue.source_scope)
        if issue.source_identity:
            identity_reviews[issue.source_identity].append(issue.message)
        else:
            reviews[(scope_id, issue.source_path, issue.source_name)].append(
                issue.message
            )
        if issue.source_path is None:
            review_fallbacks[(scope_id, issue.source_name)].append(issue.message)

    scope_cache: dict[int, dict[str, Any]] = {}

    scope_fields = partial(_section_scope_fields, scope_cache=scope_cache)

    build_inventory_rows = partial(
        _section_build_inventory_rows,
        analysis=analysis,
        records=records,
        scope_fields=scope_fields,
    )

    if detail_section == "source_inventory":
        from fwmigrate.extraction.diagnostics import inventory_diagnostic_rows

        return {"rows": list(inventory_diagnostic_rows(build_inventory_rows()))}

    review = partial(
        _section_review,
        identity_reviews=identity_reviews,
        review_fallbacks=review_fallbacks,
        reviews=reviews,
    )

    source_row = partial(_section_source_row, review=review, scope_fields=scope_fields)

    rule_rows = partial(_section_rule_rows, source_row=source_row)

    build_policy_rows = partial(
        _section_build_policy_rows, config=config, rule_rows=rule_rows, relationships=analysis.relationships
    )

    vulnerability_rows = partial(
        _section_vulnerability_rows, config=config, source_row=source_row
    )

    deferred_profile_sections = {
        "security_profile_groups",
        "vulnerability_profiles",
        "antivirus_profiles",
        "anti_spyware_profiles",
        "url_filtering_profiles",
        "wildfire_profiles",
        "file_blocking_profiles",
        "data_filtering_profiles",
        "dos_protection_profiles",
        "decryption_profiles",
        "certificates",
    }
    deferred_rule_sections = {"default_security_rules", "decryption_rules", "dos_rules"}
    if detail_section == "vulnerability_profiles":
        return {"rows": vulnerability_rows()}
    if detail_section in deferred_profile_sections:
        from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
        return {"rows": [source_row(item) for item in get_panos_collection(config, detail_section)]}
    if detail_section in deferred_rule_sections:
        from fwmigrate.vendors.palo_alto.model.config import get_panos_collection
        return {"rows": list(rule_rows(get_panos_collection(config, detail_section)))}
    if detail_section == "policies":
        return {"rows": build_policy_rows()}

    addresses, address_kind_counts, address_scope_counts = build_address_rows(
        config, analysis, defer_details, source_row
    )
    if detail_section == "addresses":
        return {"rows": addresses}
    address_groups, services, service_groups = build_group_service_rows(
        config, analysis, source_row
    )
    policies = [] if defer_details else build_policy_rows()
    nat_rows = build_nat_rows(config, rule_rows, analysis.relationships, analysis.transformations)
    interface_rows, topology_relationships, relationships_by_id, vpn_tunnels, routes = (
        build_network_rows(config, analysis, source_row, scope_fields)
    )
    validation_rows = [
        {
            "severity": item.severity,
            "domain": item.domain,
            "object_name": item.source_name,
            "object_type": item.object_type,
            "source_path": item.source_path,
            "source_identity": list(item.source_identity),
            "field": item.field,
            "message": item.message,
            **scope_fields(item.source_scope),
        }
        for item in analysis.validation.issues
    ]
    relationship_section_families = {
        "zones": "zone",
        "virtual_routers": "virtual-router",
        "logical_routers": "logical-router",
        "interface_imports": "interface-import",
        "ike_gateways": "ike-gateway",
        "ipsec_tunnels": "ipsec-tunnel",
        "globalprotect_portals": "globalprotect-portal",
        "globalprotect_gateways": "globalprotect-gateway",
        "globalprotect_tunnel_bindings": "globalprotect-gateway-tunnel-binding",
        "sdwan_interface_profiles": "sdwan-interface-profile",
        "vlans": "vlan",
        "virtual_wires": "virtual-wire",
        "gre_tunnels": "gre-tunnel",
        "ha_configs": "ha-config",
    }

    source_rows_with_relationships = partial(
        _section_source_rows_with_relationships,
        config=config,
        relationship_section_families=relationship_section_families,
        relationships_by_id=relationships_by_id,
        source_row=source_row,
    )
    object_counts = {
        "interfaces": len(config.network.interfaces) + len(config.network.interface_units),
        "topology_nodes": len(interface_rows),
        "interface_placeholders": sum(
            row.get("object_family") == "interface-placeholder"
            for row in interface_rows
        ),
        "vpn_topology_nodes": sum(
            row.get("object_family") in {"ipsec-tunnel", "globalprotect-gateway"}
            for row in interface_rows
        ),
        "topology_relationships": len(topology_relationships),
        "addresses": len(config.objects.addresses),
        "address_groups": len(address_groups),
        "services": len(services),
        "service_groups": len(service_groups),
        "policies": len(config.firewall.security_rules),
        "nat": len(nat_rows),
        "routes": len(routes),
        "vulnerability_profiles": len(config.security.vulnerability_profiles),
        "dhcp_servers": len(config.network.dhcp_servers),
        "sdwan_rules": len(config.network.sdwan_rules),
        "administrators": len(config.system.administrators),
        "ike_gateways": len(config.vpn.ike_gateways),
        "admin_roles": len(config.system.admin_roles),
        "ike_crypto_profiles": len(config.vpn.ike_crypto_profiles),
        "ipsec_crypto_profiles": len(config.vpn.ipsec_crypto_profiles),
        "ipsec_tunnels": len(config.vpn.ipsec_tunnels),
        "globalprotect_portals": len(config.vpn.globalprotect_portals),
        "globalprotect_gateways": len(config.vpn.globalprotect_gateways),
        "globalprotect_tunnel_bindings": len(config.vpn.globalprotect_tunnel_bindings),
        "local_users": len(config.identity.local_users),
        "local_user_groups": len(config.identity.local_user_groups),
        "group_mappings": len(config.identity.group_mappings),
        "sdwan_interface_profiles": len(config.network.sdwan_interface_profiles),
        "sdwan_path_quality_profiles": len(config.network.sdwan_path_quality_profiles),
        "sdwan_traffic_distribution_profiles": len(
            config.network.sdwan_traffic_distribution_profiles
        ),
        "sdwan_saas_quality_profiles": len(config.network.sdwan_saas_quality_profiles),
        "sdwan_error_correction_profiles": len(config.network.sdwan_error_correction_profiles),
        "management_profiles": len(config.network.management_profiles),
        "interface_imports": len(config.network.interface_imports),
        "virtual_routers": len(config.routing.virtual_routers),
        "logical_routers": len(config.routing.logical_routers),
        "system_settings": len(config.system.system_settings),
        "ha_configs": len(config.system.ha_configs),
        "device_setup_settings": len(config.system.device_setup_settings),
        "panorama_scopes": len(config.panorama.scopes),
        "qos_rules": len(config.firewall.qos_rules),
        "pbf_rules": len(config.routing.pbf_rules),
        "decryption_rules": len(config.firewall.decryption_rules),
        "tunnel_inspect_rules": len(config.firewall.tunnel_inspect_rules),
        "app_override_rules": len(config.firewall.app_override_rules),
        "authentication_rules": len(config.firewall.authentication_rules),
        "dos_rules": len(config.firewall.dos_rules),
        "application_groups": len(config.objects.application_groups),
        "applications": len(config.objects.custom_applications),
        "regions": len(config.objects.regions),
        "dynamic_user_groups": len(config.identity.dynamic_user_groups),
        "hip_objects": len(config.security.hip_objects),
        "hip_profiles": len(config.security.hip_profiles),
        "external_lists": len(config.objects.external_lists),
        "custom_url_categories": len(config.objects.custom_url_categories),
        "data_patterns": len(config.objects.data_patterns),
        "custom_threats": len(config.objects.custom_threats),
        "antivirus_profiles": len(config.security.antivirus_profiles),
        "anti_spyware_profiles": len(config.security.anti_spyware_profiles),
        "url_filtering_profiles": len(config.security.url_filtering_profiles),
        "file_blocking_profiles": len(config.security.file_blocking_profiles),
        "wildfire_profiles": len(config.security.wildfire_profiles),
        "data_filtering_profiles": len(config.security.data_filtering_profiles),
        "dos_protection_profiles": len(config.security.dos_protection_profiles),
        "decryption_profiles": len(config.security.decryption_profiles),
        "log_forwarding_profiles": len(config.logging.log_forwarding_profiles),
        "authentication_profiles": len(config.identity.authentication_profiles),
        "authentication_sequences": len(config.identity.authentication_sequences),
        "vlans": len(config.network.vlans),
        "virtual_wires": len(config.network.virtual_wires),
        "gre_tunnels": len(config.network.gre_tunnels),
        "dns_proxies": len(config.network.dns_proxies),
        "qos_interfaces": len(config.network.qos_interfaces),
        "qos_profiles": len(config.network.qos_profiles),
        "zone_protection_profiles": len(config.network.zone_protection_profiles),
        "monitor_profiles": len(config.network.monitor_profiles),
        "lldp_profiles": len(config.network.lldp_profiles),
        "bfd_profiles": len(config.network.bfd_profiles),
        "gp_clientless_apps": len(config.vpn.globalprotect_clientless_apps),
        "gp_clientless_app_groups": len(config.vpn.globalprotect_clientless_app_groups),
        "gp_mdms": len(config.vpn.globalprotect_mdms),
        "radius_server_profiles": len(config.identity.radius_server_profiles),
        "ldap_server_profiles": len(config.identity.ldap_server_profiles),
        "tacplus_server_profiles": len(config.identity.tacplus_server_profiles),
        "kerberos_server_profiles": len(config.identity.kerberos_server_profiles),
        "saml_idp_server_profiles": len(config.identity.saml_idp_server_profiles),
        "mfa_server_profiles": len(config.identity.mfa_server_profiles),
        "certificates": len(config.certificates.certificates),
        "ssl_tls_service_profiles": len(config.certificates.ssl_tls_service_profiles),
        "syslog_server_profiles": len(config.logging.syslog_server_profiles),
        "email_server_profiles": len(config.logging.email_server_profiles),
        "snmptrap_server_profiles": len(config.logging.snmp_trap_server_profiles),
        "http_server_profiles": len(config.logging.http_server_profiles),
        "netflow_server_profiles": len(config.logging.netflow_server_profiles),
        "password_complexities": len(config.system.password_complexities),
        "password_profiles": len(config.system.password_profiles),
        "user_id_agents": len(config.identity.user_id_agents),
        "device_objects": len(config.objects.device_objects),
        "scp_server_profiles": len(config.system.scp_server_profiles),
        "ssh_server_profiles": len(config.system.ssh_server_profiles),
        "user_id_settings": len(config.identity.user_id_settings),
        "log_setting_categories": len(config.logging.log_setting_categories),
    }
    vdoms = sorted({scope.vsys for scope in config.scopes if scope.vsys})
    from fwmigrate.extraction.diagnostics import inventory_diagnostic_rows

    inventory_rows = [] if defer_details else list(inventory_diagnostic_rows(build_inventory_rows()))
    from fwmigrate.extraction.diagnostics import domain_coverage_rows

    coverage = list(domain_coverage_rows(
        (_jsonable(item) for item in analysis.accounting.coverage), analysis.accounting.domain_statuses))
    source_only_count = sum(
        status == "SOURCE_ONLY"
        for status in analysis.accounting.record_statuses.values()
    )
    unsupported_count = sum(
        status == "UNSUPPORTED"
        for status in analysis.accounting.record_statuses.values()
    )
    lifecycle_result = evaluate_paloalto_lifecycle(
        config.detail_version or config.source_version,
        is_exact_version=bool(config.detail_version),
        cache_only=True,
    )
    return {
        "vendor": "palo_alto",
        "hostname": config.hostname,
        "source_version": config.source_version,
        "detail_version": config.detail_version,
        "summary": {
            "objects": object_counts,
            "address_inventory": {
                "total": len(config.objects.addresses),
                "loaded": len(config.objects.addresses),
                "by_kind": dict(address_kind_counts),
                "by_scope": dict(address_scope_counts),
                "completeness": "unknown",
            },
            "lifecycle": build_paloalto_lifecycle_card(lifecycle_result),
            "vdoms": vdoms,
            "scopes": vdoms,
            "scope_identities": [scope.name for scope in config.scopes],
            "scope_count": len(config.scopes),
            "records": len(records),
            "source_only_count": source_only_count,
            "unsupported_count": source_only_count + unsupported_count,
            "partial_count": sum(
                status == "PARTIAL"
                for status in analysis.accounting.record_statuses.values()
            ),
            "interfaces": len(config.network.interfaces),
            "addresses": len(config.objects.addresses) + len(config.objects.address_groups),
            "services": len(config.objects.services) + len(config.objects.service_groups),
            "schedules": len(config.objects.schedules),
            "policies": len(config.firewall.security_rules),
            "default_security_rules": len(config.firewall.default_security_rules),
            "nat_rules": len(config.nat.rules),
            "routes": sum(
                len(router.static_routes or ()) for router in config.routing.virtual_routers
            ) + sum(
                len(vrf.static_routes or ())
                for router in config.routing.logical_routers
                for vrf in router.vrfs or ()
            ),
            "virtual_routers": len(config.routing.virtual_routers),
            "logical_routers": len(config.routing.logical_routers),
            "vulnerability_profiles": len(config.security.vulnerability_profiles),
            "dhcp_servers": len(config.network.dhcp_servers),
            "sdwan_rules": len(config.network.sdwan_rules),
            "administrators": len(config.system.administrators),
            "admin_roles": len(config.system.admin_roles),
            "ike_gateways": len(config.vpn.ike_gateways),
            "ike_crypto_profiles": len(config.vpn.ike_crypto_profiles),
            "ipsec_crypto_profiles": len(config.vpn.ipsec_crypto_profiles),
            "ipsec_tunnels": len(config.vpn.ipsec_tunnels),
            "globalprotect_portals": len(config.vpn.globalprotect_portals),
            "globalprotect_gateways": len(config.vpn.globalprotect_gateways),
            "local_users": len(config.identity.local_users),
            "local_user_groups": len(config.identity.local_user_groups),
            "group_mappings": len(config.identity.group_mappings),
            "sdwan_interface_profiles": len(config.network.sdwan_interface_profiles),
            "sdwan_path_quality_profiles": len(config.network.sdwan_path_quality_profiles),
            "sdwan_traffic_distribution_profiles": len(
                config.network.sdwan_traffic_distribution_profiles
            ),
            "sdwan_saas_quality_profiles": len(config.network.sdwan_saas_quality_profiles),
            "sdwan_error_correction_profiles": len(
                config.network.sdwan_error_correction_profiles
            ),
            "unresolved_references": sum(
                item.status == "UNRESOLVED"
                for item in analysis.relationships.reference_resolutions
            ),
            "relationship_issues": len(analysis.relationships.relationship_issues),
            "validation_errors": len(analysis.validation.errors),
            "validation_warnings": len(analysis.validation.warnings),
            "validation": {
                "issue_count": len(analysis.validation.issues),
                "severity_counts": {
                    "error": len(analysis.validation.errors),
                    "warning": len(analysis.validation.warnings),
                },
            },
        },
        "scopes": [scope.model_dump() for scope in config.scopes],
        "scope_hierarchy": {
            "parents": list(analysis.relationships.scope_hierarchy.parents.items()),
            "ancestors": list(analysis.relationships.scope_hierarchy.ancestors.items()),
        },
        "extraction_coverage": coverage,
        "records_total": len(records),
        "records_returned": 0
        if defer_details
        else min(len(records), _PREVIEW_RECORD_LIMIT),
        "records_truncated": bool(records)
        if defer_details
        else len(records) > _PREVIEW_RECORD_LIMIT,
        "records": []
        if defer_details
        else [
            {
                "extraction_status": analysis.accounting.inventory_status(record),
                "kind": record.kind,
                "source_path": record.source_path,
                "name": record.name,
                "scope": record.scope.model_dump() if record.scope else None,
                "source_order": record.source_order,
                "values": record.values,
            }
            for record in records[:_PREVIEW_RECORD_LIMIT]
        ],
        "unresolved_references": []
        if defer_details
        else [
            _jsonable(item)
            for item in analysis.relationships.reference_resolutions
            if item.status != "RESOLVED"
        ],
        "validation": [_jsonable(issue) for issue in analysis.validation.issues],
        "sections": {
            "applications": [
                {
                    **source_row(item),
                    "object_id": address_object_id(
                        ("palo_alto", *source_identity(item))
                    ),
                }
                for item in config.objects.custom_applications
            ],
            **{
                name: []
                if defer_details and name in deferred_profile_sections
                else source_rows_with_relationships(name)
                for name in (
                    "tags",
                    "schedules",
                    "zones",
                    "security_profile_groups",
                    "admin_roles",
                    "dhcp_servers",
                    "sdwan_rules",
                    "administrators",
                    "local_users",
                    "local_user_groups",
                    "group_mappings",
                    "ike_gateways",
                    "ike_crypto_profiles",
                    "ipsec_crypto_profiles",
                    "ipsec_tunnels",
                    "globalprotect_portals",
                    "globalprotect_gateways",
                    "globalprotect_tunnel_bindings",
                    "sdwan_interface_profiles",
                    "sdwan_path_quality_profiles",
                    "sdwan_traffic_distribution_profiles",
                    "sdwan_saas_quality_profiles",
                    "sdwan_error_correction_profiles",
                    "management_profiles",
                    "interface_imports",
                    "virtual_routers",
                    "logical_routers",
                    "system_settings",
                    "ha_configs",
                    "device_setup_settings",
                    "panorama_scopes",
                    "application_groups",
                    "custom_applications",
                    "regions",
                    "dynamic_user_groups",
                    "hip_objects",
                    "hip_profiles",
                    "external_lists",
                    "custom_url_categories",
                    "data_patterns",
                    "custom_threats",
                    "antivirus_profiles",
                    "anti_spyware_profiles",
                    "url_filtering_profiles",
                    "file_blocking_profiles",
                    "wildfire_profiles",
                    "data_filtering_profiles",
                    "dos_protection_profiles",
                    "decryption_profiles",
                    "log_forwarding_profiles",
                    "authentication_profiles",
                    "authentication_sequences",
                    "vlans",
                    "virtual_wires",
                    "gre_tunnels",
                    "dns_proxies",
                    "qos_interfaces",
                    "qos_profiles",
                    "zone_protection_profiles",
                    "monitor_profiles",
                    "lldp_profiles",
                    "bfd_profiles",
                    "gp_clientless_apps",
                    "gp_clientless_app_groups",
                    "gp_mdms",
                    "radius_server_profiles",
                    "ldap_server_profiles",
                    "tacplus_server_profiles",
                    "kerberos_server_profiles",
                    "saml_idp_server_profiles",
                    "mfa_server_profiles",
                    "certificates",
                    "ssl_tls_service_profiles",
                    "syslog_server_profiles",
                    "email_server_profiles",
                    "snmptrap_server_profiles",
                    "http_server_profiles",
                    "netflow_server_profiles",
                    "password_complexities",
                    "password_profiles",
                    "user_id_agents",
                    "device_objects",
                    "scp_server_profiles",
                    "ssh_server_profiles",
                    "user_id_settings",
                    "log_setting_categories",
                )
            },
            "qos_rules": list(rule_rows(config.firewall.qos_rules)),
            "pbf_rules": list(rule_rows(config.routing.pbf_rules)),
            "decryption_rules": []
            if defer_details
            else list(rule_rows(config.firewall.decryption_rules)),
            "tunnel_inspect_rules": list(rule_rows(config.firewall.tunnel_inspect_rules)),
            "app_override_rules": list(rule_rows(config.firewall.app_override_rules)),
            "authentication_rules": list(rule_rows(config.firewall.authentication_rules)),
            "dos_rules": [] if defer_details else list(rule_rows(config.firewall.dos_rules)),
            "default_security_rules": []
            if defer_details
            else list(rule_rows(config.firewall.default_security_rules)),
            "extraction_coverage": coverage,
            "source_inventory": inventory_rows,
            "interfaces": interface_rows,
            "interface_topology": interface_rows,
            "addresses": addresses,
            "address_groups": address_groups,
            "services": services,
            "service_groups": service_groups,
            "policies": policies,
            "nat": nat_rows,
            "routes": routes,
            "vpn_inspector": build_paloalto_vpn_inspector(
                config, analysis.relationships, analysis.transformations,
            ),
            "vpn_tunnels": vpn_tunnels,
            "vpn_phase2": [
                {
                    **proxy.model_dump(
                        mode="json", exclude={"raw_extra", "explicit_fields"}
                    ),
                    "tunnel": tunnel.name,
                    "additional_settings": proxy.raw_extra,
                    **scope_fields(tunnel),
                }
                for tunnel in config.vpn.ipsec_tunnels
                for proxy in tunnel.proxy_ids or ()
            ],
            "validation": validation_rows,
            "unresolved_references": []
            if defer_details
            else [
                f"{item.owner_name}.{item.owner_field}: {item.reference_name}"
                for item in analysis.relationships.reference_resolutions
                if item.status == "UNRESOLVED"
            ],
            "vulnerability_profiles": [] if defer_details else vulnerability_rows(),
        },
    }
