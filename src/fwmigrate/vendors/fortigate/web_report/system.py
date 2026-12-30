"""System, authentication, security profiles, wireless, and logging web report builders."""

from __future__ import annotations

from typing import Any

from fwmigrate.vendors.fortigate.transform.address_families import ipv4_vips
from fwmigrate.source_reporting.identity_names import directory_group_fields
from fwmigrate.source_reporting.object_relationships import fortigate_owner_id
from ..derived import DerivedViews
from ..model.config import FortiGateConfig
from ..reporting.system import email_alert_records, fctems_configuration_state
from ..relationships.references.dns import index_dns_domain_filter_tables
from ..relationships.references.rules.identity import resolve_auth_schemes
from ..validation.index import ValidationIssueIndex
from .shared import (
    _dnsfilter_profile_details,
    _messages,
    _review,
    _source_details,
    _source_rows,
    _ssl_ssh_profile_details,
)


# These sections are independently buildable and share the full-report row definitions.
DEFERRED_SYSTEM_SECTIONS = frozenset({
    "profile_groups", "ips_sensors", "antivirus_profiles", "webfilter_profiles", "dnsfilter_profiles", "application_lists", "ssl_ssh_profiles", "file_filter_profiles", "emailfilter_profiles", "voip_profiles", "waf_profiles", "dlp_profiles", "certificates",
})


def build_deferred_system_section(config: FortiGateConfig, derived: DerivedViews, section: str) -> list[dict[str, Any]]:
    if section == "profile_groups":
        return _source_rows(
            config.security.profile_groups,
            (
                "name", "vdom", "application_list", "av_profile", "ips_sensor", "webfilter_profile",
                "dnsfilter_profile", "ssl_ssh_profile", "casb_profile", "cifs_profile",
                "diameter_filter_profile", "dlp_profile", "emailfilter_profile", "file_filter_profile",
                "icap_profile", "profile_protocol_options", "sctp_filter_profile", "ssh_filter_profile",
                "ips_voip_filter", "videofilter_profile", "virtual_patch_profile", "voip_profile", "waf_profile",
            ),
        )
    if section == "ips_sensors":
        return _source_rows(
            config.security.ips_sensors,
            ("name", "vdom", "comment", "block_malicious_url", "scan_botnet_connections", "extended_log", "replacemsg_group", "entries"),
        )
    if section == "antivirus_profiles":
        return [_source_details(item) for item in config.security.antivirus_profiles]
    if section == "webfilter_profiles":
        return [
            {
                **_source_details(item),
                "ftgd_wf_options": (item.ftgd_wf.options if item.ftgd_wf else item.ftgd_options),
                "ftgd_wf_overrides": (item.ftgd_wf.overrides if item.ftgd_wf else item.ftgd_ovrd),
                "ftgd_wf_exempt_quota": item.ftgd_wf.exempt_quota if item.ftgd_wf else None,
                "ftgd_wf_rate_image_urls": item.ftgd_wf.rate_image_urls if item.ftgd_wf else None,
            }
            for item in config.security.web_filter_profiles
        ]
    if section == "dnsfilter_profiles":
        dns_tables = index_dns_domain_filter_tables(config) if config.security.dns_filter_profiles else {}
        return [_dnsfilter_profile_details(config, item, dns_tables) for item in config.security.dns_filter_profiles]
    if section == "application_lists":
        return [_source_details(item) for item in config.security.application_lists]
    if section == "ssl_ssh_profiles":
        return [_ssl_ssh_profile_details(derived.references, item) for item in config.security.ssl_ssh_profiles]
    if section == "file_filter_profiles":
        return [_source_details(item) for item in config.security.file_filter_profiles]
    if section == "emailfilter_profiles":
        return [_source_details(item) for item in config.security.email_filter_profiles]
    if section == "voip_profiles":
        return [_source_details(item) for item in config.security.voip_profiles]
    if section == "waf_profiles":
        return [_source_details(item) for item in config.security.waf_profiles]
    if section == "dlp_profiles":
        return [_source_details(item) for item in config.security.dlp_profiles]
    if section == "certificates":
        return _source_rows(
            config.certificates.certificates,
            (
                "name", "store", "vdom", "ca_identifier", "comments", "source", "source_ip",
                "range", "scep_url", "private_key_configured", "password_configured",
            ),
        )
    raise ValueError(f"Unsupported deferred system section: {section}")


def _fctems_report_rows(config: FortiGateConfig) -> list[dict[str, Any]]:
    rows = []
    for item in config.identity.forticlient_ems_entries:
        state = fctems_configuration_state(item)
        if state == "Empty slot":
            continue
        row = _source_details(item)
        row.pop("source_has_content", None)
        row["configuration_state"] = state
        rows.append(row)
    return rows


def build_system_sections(
    config: FortiGateConfig,
    derived: DerivedViews,
    issue_index: ValidationIssueIndex,
    *,
    defer_details: bool = False,
) -> dict[str, Any]:
    """Build system, user/auth, UTM profile, automation, wireless, and logging sections."""
    administrators = []
    for item in config.system.administrators:
        resolution = derived.administrator_remote_groups.get((item.cli_vdom or "global", item.name))
        administrators.append(
            {
                **{key: value for key, value in _source_details(item).items() if key != "cli_vdom"},
                "vdom": item.cli_vdom,
                "remote_group_status": resolution.status if resolution else None,
                "remote_group_resolved_name": resolution.resolved_name if resolution else None,
                "remote_group_resolved_vdom": resolution.resolved_vdom if resolution else None,
                "remote_group_matches": [
                    {
                        "server_name": match.server_name,
                        "group_name": match.group_name,
                        "server_type": "LDAP" if match.is_ldap else "Other",
                    }
                    for match in resolution.matches
                ]
                if resolution
                else [],
                "review": _review(
                    _messages(
                        issue_index,
                        vdom=item.cli_vdom or "global",
                        names=(item.name,),
                        domains=("administrator",),
                    )
                ),
            }
        )

    return {
        "user_groups": _source_rows(
            config.identity.user_groups,
            (
                "name", "vdom", "id", "group_type", "members", "matches", "guests",
                "authtimeout", "auth_concurrent_override", "auth_concurrent_value",
            ),
        ),
        "fsso_groups": [
            {
                **_source_details(item),
                **directory_group_fields(item.name),
                "directory_policy_count": len(set(evidence.policy_ids)),
                "server_resolution": evidence.server_resolution,
                "user_groups": list(evidence.user_groups),
                "policy_ids": list(evidence.policy_ids),
            }
            for item, evidence in zip(config.identity.fsso_groups, derived.fsso_group_evidence, strict=True)
        ],
        "admin_profiles": [
            {
                **{key: value for key, value in _source_details(item).items() if key != "scope"},
                "profile_scope": item.scope,
                "vdom": item.cli_vdom,
            }
            for item in config.system.admin_profiles
        ],
        "ips_sensors": [] if defer_details else build_deferred_system_section(config, derived, "ips_sensors"),
        "external_resources": _source_rows(config.objects.external_resources, ("name", "vdom", "type", "resource", "comments", "refresh_rate")),
        "service_categories": _source_rows(config.objects.service_categories, ("name", "vdom", "comment")),
        "local_users": [_source_details(item) for item in config.identity.local_users],
        "administrators": administrators,
        "fortigate_auth_rules": [
            {**_source_details(rule), "scheme_resolution": resolve_auth_schemes(derived.references, rule)}
            for rule in config.identity.authentication_rules
        ],
        "auth_schemes": _source_rows(config.identity.authentication_schemes, ("name", "method", "user_database", "vdom")),
        "session_ttl_ports": _source_rows(config.system.session_ttl_ports, ("id", "protocol", "start_port", "end_port", "timeout", "vdom")),
        "session_helpers": _source_rows(config.firewall.session_helpers, ("id", "name", "vdom", "protocol", "port")),
        "profile_groups": [] if defer_details else build_deferred_system_section(config, derived, "profile_groups"),
        "ips_settings": _source_rows(config.security.ips_settings, (
            "vdom", "proxy_inline_ips", "ha_session_pickup", "ips_packet_quota",
            "packet_log_history", "packet_log_memory", "packet_log_post_attack",
        )),
        "kmip_servers": _source_rows(
            config.certificates.kmip_servers,
            ("name", "vdom", "interface", "interface_select_method", "source_ip", "source_port", "username", "password_configured", "ssl_min_proto_version", "server_identity_check", "server_list"),
        ),
        "kerberos_keytabs": _source_rows(
            config.certificates.kerberos_keytabs,
            ("name", "vdom", "principal", "ldap_server", "pac_data", "keytab_configured"),
        ),
        "router_settings": _source_rows(config.routing.router_settings, ("vdom", "hostname", "show_filter")),
        "sdn_proxies": _source_rows(
            config.network.sdn_proxies,
            ("name", "vdom", "type", "server", "server_port", "username", "password_configured"),
        ),
        "on_demand_sniffers": _source_rows(
            config.system.on_demand_sniffers,
            ("name", "vdom", "interface", "hosts", "ports", "protocols", "max_packet_count", "non_ip_packet", "advanced_filter"),
        ),
        "affinity_interrupts": _source_rows(config.system.affinity_interrupts, ("id", "interrupt", "affinity_cpumask", "default_affinity_cpumask")),
        "serial_ports": _source_rows(config.system.serial_ports, ("name",)),
        "firewall_regions": _source_rows(config.objects.firewall_regions, ("id", "name", "city")),
        "vendor_macs": _source_rows(config.objects.vendor_macs, ("id", "name", "mac_number", "obsolete")),
        "system_global": [_source_details(item) for item in config.system.global_settings],
        "system_settings": [_source_details(item) for item in config.system.system_settings],
        "system_dns": [_source_details(item) for item in config.system.dns_settings],
        "email_alerts": [
            {"name": name, "source_path": path, **_source_details(item)}
            for path, name, item in email_alert_records(config)
        ],
        "system_ntp": [_source_details(item) for item in config.system.ntp_settings],
        "ha_config": [{**_source_details(item), "object_id": fortigate_owner_id("ha_config", item, i)} for i, item in enumerate(config.system.ha_settings)],
        "snmp_sysinfo": [_source_details(item) for item in config.system.snmp_sysinfo],
        "snmp_communities": [_source_details(item) for item in config.system.snmp_communities],
        "snmp_users": [_source_details(item) for item in config.system.snmp_users],
        "fortiguard": [_source_details(item) for item in config.system.fortiguard],
        "fortiextenders": [_source_details(item) for item in config.network.fortiextenders],
        "traffic_shapers": [_source_details(item) for item in config.network.traffic_shapers],
        "ldb_monitors": [_source_details(item) for item in config.nat.ldb_monitors],
        "virtual_servers": _source_rows(
            (item for item in ipv4_vips(config) if item.type == "server-load-balance" or item.realservers),
            ("name", "vdom", "type", "status", "extip", "extintf", "extport", "server_type", "ldb_method", "monitor", "realservers", "comment"),
        ),
        "antivirus_profiles": [] if defer_details else build_deferred_system_section(config, derived, "antivirus_profiles"),
        "antivirus_settings": [_source_details(item) for item in config.security.antivirus_settings],
        "webfilter_profiles": [] if defer_details else build_deferred_system_section(config, derived, "webfilter_profiles"),
        "webfilter_search_engines": [_source_details(item) for item in config.security.web_filter_search_engines],
        "icap_profiles": [_source_details(item) for item in config.security.icap_profiles],
        "virtual_patch_profiles": [_source_details(item) for item in config.security.virtual_patch_profiles],
        "fctems": _fctems_report_rows(config),
        "ssh_settings": [_source_details(item) for item in config.certificates.ssh_settings],
        "ssh_local_cas": [_source_details(item) for item in config.certificates.ssh_local_cas],
        "ssh_local_keys": [_source_details(item) for item in config.certificates.ssh_local_keys],
        "urlfilter_tables": [_source_details(item) for item in config.security.url_filter_tables],
        "dns_domain_filter_tables": [_source_details(item) for item in config.security.dns_domain_filter_tables],
        "webfilter_local_categories": [_source_details(item) for item in config.security.web_filter_local_categories],
        "webfilter_local_ratings": [_source_details(item) for item in config.security.web_filter_local_ratings],
        "webfilter_overrides": [_source_details(item) for item in config.security.web_filter_overrides],
        "dnsfilter_profiles": [] if defer_details else build_deferred_system_section(config, derived, "dnsfilter_profiles"),
        "application_lists": [] if defer_details else build_deferred_system_section(config, derived, "application_lists"),
        "file_filter_profiles": [] if defer_details else build_deferred_system_section(config, derived, "file_filter_profiles"),
        "emailfilter_profiles": [] if defer_details else build_deferred_system_section(config, derived, "emailfilter_profiles"),
        "voip_profiles": [] if defer_details else build_deferred_system_section(config, derived, "voip_profiles"),
        "waf_profiles": [] if defer_details else build_deferred_system_section(config, derived, "waf_profiles"),
        "ssl_ssh_profiles": [] if defer_details else build_deferred_system_section(config, derived, "ssl_ssh_profiles"),
        "dlp_profiles": [] if defer_details else build_deferred_system_section(config, derived, "dlp_profiles"),
        "dlp_dependencies": [_source_details(item) for item in config.security.dlp_dependencies],
        "automation_stitches": [_source_details(item) for item in config.automation.automation_stitches],
        "automation_triggers": [_source_details(item) for item in config.automation.automation_triggers],
        "automation_actions": [_source_details(item) for item in config.automation.automation_actions],
        "ldap_servers": [_source_details(item) for item in config.identity.ldap_servers],
        "radius_servers": [_source_details(item) for item in config.identity.radius_servers],
        "tacacs_servers": [_source_details(item) for item in config.identity.tacacs_servers],
        "fsso_servers": [_source_details(item) for item in config.identity.fsso_servers],
        "fsso_pollings": [_source_details(item) for item in config.identity.fsso_polling_entries],
        "fortitokens": [_source_details(item) for item in config.identity.fortitokens],
        "user_settings": [_source_details(item) for item in config.identity.user_settings],
        "password_policies": [_source_details(item) for item in config.identity.password_policies],
        "system_password_policies": [_source_details(item) for item in config.identity.system_password_policies],
        "wireless_vaps": [_source_details(item) for item in config.wireless.wireless_vaps],
        "wireless_wtps": [_source_details(item) for item in config.wireless.wireless_wtps],
        "wtp_profiles": [_source_details(item) for item in config.wireless.wtp_profiles],
        "wids_profiles": [_source_details(item) for item in config.wireless.wids_profiles],
        "syslog_settings": [_source_details(item) for item in config.logging.syslog_settings],
        "fortianalyzer_settings": [_source_details(item) for item in config.logging.fortianalyzer_settings],
        "log_fortiguard_settings": [_source_details(item) for item in config.logging.log_fortiguard_settings],
        "log_memory_settings": [_source_details(item) for item in config.logging.log_memory_settings],
        "log_disk_settings": [_source_details(item) for item in config.logging.log_disk_settings],
        "log_settings": [_source_details(item) for item in config.logging.log_settings],
        "log_threat_weights": [_source_details(item) for item in config.logging.log_threat_weights],
        "system_storages": [_source_details(item) for item in config.system.system_storage_entries],
        "certificates": [] if defer_details else build_deferred_system_section(config, derived, "certificates"),
        "saml_servers": [_source_details(item) for item in config.identity.saml_servers],
        "guest_users": [_source_details(item) for item in config.identity.guest_users],
    }
