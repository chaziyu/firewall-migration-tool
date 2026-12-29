from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.certificates.certificate import (
    _extract_certificates,
)
from fwmigrate.vendors.fortigate.extraction.certificates.keytab import _extract_keytabs
from fwmigrate.vendors.fortigate.extraction.certificates.kmip import _extract_kmip
from fwmigrate.vendors.fortigate.extraction.certificates.ssh import _extract_ssh_proxy
from fwmigrate.vendors.fortigate.extraction.firewall.local_in import (
    _extract_local_in_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.proxy import (
    _extract_selected_proxy_policies,
)
from fwmigrate.vendors.fortigate.extraction.identity.authentication import (
    _extract_selected_auth_policies,
    _extract_selected_authentication_rules,
    _extract_selected_authentication_schemes,
)
from fwmigrate.vendors.fortigate.extraction.identity.forticlient import _extract_fctems
from fwmigrate.vendors.fortigate.extraction.identity.fortitoken import (
    _extract_fortitokens,
)
from fwmigrate.vendors.fortigate.extraction.identity.nac import (
    _extract_nac_settings,
    _extract_selected_nac_policies,
)
from fwmigrate.vendors.fortigate.extraction.identity.password_policy import (
    _extract_selected_password_policies,
    _extract_selected_system_password_policies,
)
from fwmigrate.vendors.fortigate.extraction.identity.saml import (
    _extract_selected_saml_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.servers import (
    _extract_fsso_pollings,
    _extract_fsso_servers,
    _extract_ldap_servers,
    _extract_radius_servers,
    _extract_tacacs_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.user import (
    _extract_guest_users,
    _extract_selected_user_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.fortiguard import (
    _extract_selected_log_fortiguard_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.netflow import (
    _extract_system_netflow,
)
from fwmigrate.vendors.fortigate.extraction.logging.settings import (
    _extract_fortianalyzer_setting,
    _extract_log_disk_settings,
    _extract_selected_log_memory_settings,
    _extract_selected_log_settings,
    _extract_syslog_setting,
)
from fwmigrate.vendors.fortigate.extraction.logging.threat_weight import (
    _extract_log_threat_weight,
)
from fwmigrate.vendors.fortigate.extraction.nat.vip import (
    _extract_selected_ldb_monitors,
)
from fwmigrate.vendors.fortigate.extraction.network.dhcp import _extract_dhcp6_servers
from fwmigrate.vendors.fortigate.extraction.network.fortiextender import (
    _extract_fortiextenders,
)
from fwmigrate.vendors.fortigate.extraction.network.ipam import _extract_system_ipam
from fwmigrate.vendors.fortigate.extraction.network.sdn import _extract_sdn_proxy
from fwmigrate.vendors.fortigate.extraction.network.traffic_shaping import (
    _extract_selected_traffic_shapers,
)
from fwmigrate.vendors.fortigate.extraction.objects.address_template import (
    _extract_address6_templates,
)
from fwmigrate.vendors.fortigate.extraction.objects.proxy_address import (
    _extract_selected_proxy_addresses,
)
from fwmigrate.vendors.fortigate.extraction.objects.vendor_metadata import (
    _extract_selected_firewall_regions,
    _extract_selected_vendor_macs,
)
from fwmigrate.vendors.fortigate.extraction.routing.dynamic import (
    _extract_router_bgp,
    _extract_router_ospf,
)
from fwmigrate.vendors.fortigate.extraction.routing.filters import (
    _extract_aspath_lists,
    _extract_community_lists,
    _extract_prefix_lists,
    _extract_route_maps,
)
from fwmigrate.vendors.fortigate.extraction.routing.multicast import (
    _extract_router_multicast,
)
from fwmigrate.vendors.fortigate.extraction.routing.ospf import (
    _extract_selected_ospf_ipv6_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.policy_route import (
    _extract_policy_routes,
)
from fwmigrate.vendors.fortigate.extraction.routing.rip import (
    _extract_selected_rip_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.settings import (
    _extract_selected_router_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.security.antivirus import (
    _extract_antivirus_profiles,
    _extract_antivirus_settings,
)
from fwmigrate.vendors.fortigate.extraction.security.application import (
    _extract_application_lists,
)
from fwmigrate.vendors.fortigate.extraction.security.dns_filter import (
    _extract_dns_domain_filter_tables,
    _extract_dnsfilter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.email_filter import (
    _extract_selected_email_filter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.file_filter import (
    _extract_file_filter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.icap import _extract_icap_profiles
from fwmigrate.vendors.fortigate.extraction.security.ips import (
    _extract_selected_ips_settings,
)
from fwmigrate.vendors.fortigate.extraction.security.ssl_ssh import (
    _extract_ssl_ssh_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.virtual_patch import (
    _extract_selected_virtual_patch_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.voip import _extract_voip_profiles
from fwmigrate.vendors.fortigate.extraction.security.waf import _extract_waf_profiles
from fwmigrate.vendors.fortigate.extraction.security.web_filter import (
    _extract_selected_web_filter_local_categories,
    _extract_selected_web_filter_local_ratings,
    _extract_selected_web_filter_overrides,
    _extract_selected_web_filter_search_engines,
    _extract_urlfilter_tables,
    _extract_webfilter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.switching.fortilink import (
    _extract_fortilink_settings,
)
from fwmigrate.vendors.fortigate.extraction.switching.local_switch import (
    _extract_selected_physical_switches,
)
from fwmigrate.vendors.fortigate.extraction.switching.policies import (
    _extract_selected_switch_8021x_policies,
    _extract_selected_switch_lldp_profiles,
    _extract_selected_switch_local_access_policies,
    _extract_selected_switch_port_policies,
    _extract_selected_switch_qos_policies,
    _extract_selected_switch_vlan_policies,
)
from fwmigrate.vendors.fortigate.extraction.switching.switch import (
    _extract_managed_switches,
    _extract_virtual_switches,
)
from fwmigrate.vendors.fortigate.extraction.system.diagnostics import (
    _extract_selected_affinity_interrupts,
    _extract_selected_on_demand_sniffers,
    _extract_selected_serial_ports,
)
from fwmigrate.vendors.fortigate.extraction.system.dns import (
    _extract_dns_databases,
    _extract_selected_dns_settings,
)
from fwmigrate.vendors.fortigate.extraction.system.email import _extract_email_settings
from fwmigrate.vendors.fortigate.extraction.system.fortiguard import (
    _extract_selected_fortiguard,
)
from fwmigrate.vendors.fortigate.extraction.system.ha import _extract_system_ha
from fwmigrate.vendors.fortigate.extraction.system.ntp import _extract_system_ntp
from fwmigrate.vendors.fortigate.extraction.system.settings import (
    _extract_selected_global_settings,
    _extract_selected_system_settings,
    _extract_session_ttl_ports,
)
from fwmigrate.vendors.fortigate.extraction.system.snmp import (
    _extract_selected_snmp_sysinfo,
    _extract_snmp_communities,
    _extract_snmp_users,
)
from fwmigrate.vendors.fortigate.extraction.system.storage import (
    _extract_selected_system_storage_entries,
)
from fwmigrate.vendors.fortigate.extraction.vpn.ike import _extract_system_ike
from fwmigrate.vendors.fortigate.extraction.wireless.controller import (
    _extract_wireless_vaps,
    _extract_wireless_wtps,
    _extract_wtp_profiles,
)
from fwmigrate.vendors.fortigate.extraction.wireless.profiles import (
    _extract_selected_wids_profiles,
)
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig


def extract_selected_sections(tree: SectionIndex, config: FortiGateConfig) -> None:
    _extract_selected_authentication_rules(tree, config)
    _extract_selected_authentication_schemes(tree, config)
    _extract_session_ttl_ports(tree, config)
    _extract_selected_nac_policies(tree, config)
    _extract_nac_settings(tree, config)
    _extract_address6_templates(tree, config)
    _extract_selected_ips_settings(tree, config)
    _extract_kmip(tree, config)
    _extract_keytabs(tree, config)
    _extract_selected_router_settings(tree, config)
    _extract_sdn_proxy(tree, config)
    _extract_selected_on_demand_sniffers(tree, config)
    _extract_selected_affinity_interrupts(tree, config)
    _extract_selected_serial_ports(tree, config)
    _extract_selected_firewall_regions(tree, config)
    _extract_selected_vendor_macs(tree, config)

    # System / HA / SNMP / DNS / NTP / FortiGuard
    _extract_selected_global_settings(tree, config)
    _extract_selected_dns_settings(tree, config)
    _extract_dns_databases(tree, config)
    _extract_system_ntp(tree, config)
    _extract_email_settings(tree, config)
    _extract_system_netflow(tree, config)
    _extract_selected_system_settings(tree, config)
    _extract_system_ike(tree, config)
    _extract_selected_virtual_patch_profiles(tree, config)
    _extract_icap_profiles(tree, config)
    _extract_fctems(tree, config)
    _extract_ssh_proxy(tree, config)
    _extract_dhcp6_servers(tree, config)
    _extract_virtual_switches(tree, config)
    _extract_selected_physical_switches(tree, config)
    _extract_system_ha(tree, config)
    _extract_selected_snmp_sysinfo(tree, config)
    _extract_snmp_communities(tree, config)
    _extract_snmp_users(tree, config)
    _extract_selected_fortiguard(tree, config)

    # Dynamic Routing & Multicast
    _extract_router_bgp(tree, config)
    _extract_router_ospf(tree, config)
    _extract_selected_ospf_ipv6_settings(tree, config)
    _extract_selected_rip_settings(tree, config)
    _extract_policy_routes(tree, config, "router policy", "ipv4")
    _extract_policy_routes(tree, config, "router policy6", "ipv6")
    _extract_prefix_lists(tree, config, "router prefix-list", "ipv4")
    _extract_prefix_lists(tree, config, "router prefix-list6", "ipv6")
    _extract_route_maps(tree, config)
    _extract_aspath_lists(tree, config)
    _extract_community_lists(tree, config)
    _extract_router_multicast(tree, config)
    _extract_system_ipam(tree, config)
    _extract_fortiextenders(tree, config)

    # Extended Policies & Shapers
    _extract_selected_proxy_policies(tree, config)
    _extract_selected_proxy_addresses(tree, config)
    _extract_selected_auth_policies(tree, config)
    _extract_selected_traffic_shapers(tree, config)
    _extract_selected_ldb_monitors(tree, config)

    # Security Profiles
    _extract_antivirus_settings(tree, config)
    _extract_antivirus_profiles(tree, config)
    _extract_webfilter_profiles(tree, config)
    _extract_selected_web_filter_search_engines(tree, config)
    _extract_urlfilter_tables(tree, config)
    _extract_dns_domain_filter_tables(tree, config)
    _extract_selected_web_filter_local_categories(tree, config)
    _extract_selected_web_filter_local_ratings(tree, config)
    _extract_selected_web_filter_overrides(tree, config)
    _extract_dnsfilter_profiles(tree, config)
    _extract_application_lists(tree, config)
    _extract_file_filter_profiles(tree, config)
    _extract_selected_email_filter_profiles(tree, config)
    _extract_voip_profiles(tree, config)
    _extract_waf_profiles(tree, config)
    _extract_ssl_ssh_profiles(tree, config)

    # User & Auth Extensions
    _extract_ldap_servers(tree, config)
    _extract_radius_servers(tree, config)
    _extract_tacacs_servers(tree, config)
    _extract_fsso_servers(tree, config)
    _extract_fsso_pollings(tree, config)
    _extract_fortitokens(tree, config)
    _extract_selected_user_settings(tree, config)
    _extract_selected_password_policies(tree, config)
    _extract_selected_system_password_policies(tree, config)

    # WiFi, Switch & Logging
    _extract_wireless_vaps(tree, config)
    _extract_wireless_wtps(tree, config)
    _extract_wtp_profiles(tree, config)
    _extract_selected_wids_profiles(tree, config)
    _extract_managed_switches(tree, config)
    _extract_fortilink_settings(tree, config)
    for syslog_name, path in (
        ("syslogd", "log syslogd setting"),
        ("syslogd2", "log syslogd2 setting"),
        ("syslogd3", "log syslogd3 setting"),
        ("syslogd4", "log syslogd4 setting"),
    ):
        _extract_syslog_setting(tree, config, path, syslog_name)
    _extract_selected_log_memory_settings(tree, config)
    _extract_log_disk_settings(tree, config)
    _extract_selected_log_settings(tree, config)
    _extract_log_threat_weight(tree, config)
    _extract_guest_users(tree, config)
    _extract_selected_switch_port_policies(tree, config)
    _extract_selected_switch_8021x_policies(tree, config)
    _extract_selected_switch_local_access_policies(tree, config)
    _extract_selected_switch_lldp_profiles(tree, config)
    _extract_selected_switch_qos_policies(tree, config)
    _extract_selected_switch_vlan_policies(tree, config)

    for store in ("local", "ca", "remote"):
        _extract_certificates(tree, config, store)
    _extract_local_in_policies(tree, config, "firewall local-in-policy", "ipv4")
    _extract_local_in_policies(tree, config, "firewall local-in-policy6", "ipv6")
    for target_name, path in (
        ("fortianalyzer", "log fortianalyzer setting"),
        ("fortianalyzer2", "log fortianalyzer2 setting"),
        ("fortianalyzer3", "log fortianalyzer3 setting"),
    ):
        _extract_fortianalyzer_setting(tree, config, path, target_name)
    _extract_selected_log_fortiguard_settings(tree, config)
    _extract_selected_system_storage_entries(tree, config)
    _extract_selected_saml_servers(tree, config)
