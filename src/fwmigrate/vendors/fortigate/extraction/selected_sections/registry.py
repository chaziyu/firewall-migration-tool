from __future__ import annotations

from fwmigrate.vendors.fortigate.extraction.certificates.certificate import (
    extract_certificates,
)
from fwmigrate.vendors.fortigate.extraction.certificates.keytab import extract_keytabs
from fwmigrate.vendors.fortigate.extraction.certificates.kmip import (
    extract_kmip_servers,
)
from fwmigrate.vendors.fortigate.extraction.certificates.ssh import (
    extract_ssh_configuration,
)
from fwmigrate.vendors.fortigate.extraction.firewall.local_in import (
    extract_local_in_policies,
)
from fwmigrate.vendors.fortigate.extraction.firewall.proxy import (
    extract_proxy_policies,
)
from fwmigrate.vendors.fortigate.extraction.identity.authentication import (
    extract_auth_policies,
    extract_authentication_rules,
    extract_authentication_schemes,
)
from fwmigrate.vendors.fortigate.extraction.identity.forticlient import (
    extract_forticlient_ems_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.fortitoken import (
    extract_fortitokens,
)
from fwmigrate.vendors.fortigate.extraction.identity.nac import (
    extract_nac_policies,
    extract_nac_settings,
)
from fwmigrate.vendors.fortigate.extraction.identity.password_policy import (
    extract_password_policies,
    extract_system_password_policies,
)
from fwmigrate.vendors.fortigate.extraction.identity.saml import (
    extract_saml_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.servers import (
    extract_fsso_pollings,
    extract_fsso_servers,
    extract_ldap_servers,
    extract_radius_servers,
    extract_tacacs_servers,
)
from fwmigrate.vendors.fortigate.extraction.identity.user import (
    extract_guest_users,
    extract_user_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.fortiguard import (
    extract_log_fortiguard_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.netflow import (
    extract_netflow_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.settings import (
    extract_fortianalyzer_settings,
    extract_log_disk_settings,
    extract_log_memory_settings,
    extract_log_settings,
    extract_syslog_settings,
)
from fwmigrate.vendors.fortigate.extraction.logging.threat_weight import (
    extract_log_threat_weight,
)
from fwmigrate.vendors.fortigate.extraction.nat.vip import (
    extract_ldb_monitors,
)
from fwmigrate.vendors.fortigate.extraction.network.dhcp import extract_dhcp6_servers
from fwmigrate.vendors.fortigate.extraction.network.fortiextender import (
    extract_fortiextenders,
)
from fwmigrate.vendors.fortigate.extraction.network.ipam import extract_ipam_settings
from fwmigrate.vendors.fortigate.extraction.network.sdn import extract_sdn_proxies
from fwmigrate.vendors.fortigate.extraction.network.traffic_shaping import (
    extract_traffic_shapers,
)
from fwmigrate.vendors.fortigate.extraction.objects.address_template import (
    extract_address6_templates,
)
from fwmigrate.vendors.fortigate.extraction.objects.proxy_address import (
    extract_proxy_addresses,
)
from fwmigrate.vendors.fortigate.extraction.objects.vendor_metadata import (
    extract_firewall_regions,
    extract_vendor_macs,
)
from fwmigrate.vendors.fortigate.extraction.routing.dynamic import (
    extract_bgp_settings,
    extract_ospf_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.filters import (
    extract_as_path_lists,
    extract_community_lists,
    extract_prefix_lists,
    extract_route_maps,
)
from fwmigrate.vendors.fortigate.extraction.routing.multicast import (
    extract_router_multicast_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.ospf import (
    extract_ospf_ipv6_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.policy_route import (
    extract_policy_routes,
)
from fwmigrate.vendors.fortigate.extraction.routing.rip import (
    extract_rip_settings,
)
from fwmigrate.vendors.fortigate.extraction.routing.settings import (
    extract_router_settings,
)
from fwmigrate.vendors.fortigate.extraction.section_index import SectionIndex
from fwmigrate.vendors.fortigate.extraction.security.antivirus import (
    extract_antivirus_profiles,
    extract_antivirus_settings,
)
from fwmigrate.vendors.fortigate.extraction.security.application import (
    extract_application_lists,
)
from fwmigrate.vendors.fortigate.extraction.security.dns_filter import (
    extract_dns_domain_filter_tables,
    extract_dns_filter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.email_filter import (
    extract_email_filter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.file_filter import (
    extract_file_filter_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.icap import extract_icap_profiles
from fwmigrate.vendors.fortigate.extraction.security.ips import (
    extract_ips_settings,
)
from fwmigrate.vendors.fortigate.extraction.security.ssl_ssh import (
    extract_ssl_ssh_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.virtual_patch import (
    extract_virtual_patch_profiles,
)
from fwmigrate.vendors.fortigate.extraction.security.voip import extract_voip_profiles
from fwmigrate.vendors.fortigate.extraction.security.waf import extract_waf_profiles
from fwmigrate.vendors.fortigate.extraction.security.web_filter import (
    extract_url_filter_tables,
    extract_web_filter_local_categories,
    extract_web_filter_local_ratings,
    extract_web_filter_overrides,
    extract_web_filter_profiles,
    extract_web_filter_search_engines,
)
from fwmigrate.vendors.fortigate.extraction.switching.fortilink import (
    extract_fortilink_settings,
)
from fwmigrate.vendors.fortigate.extraction.switching.local_switch import (
    extract_physical_switches,
)
from fwmigrate.vendors.fortigate.extraction.switching.policies import (
    extract_switch_8021x_policies,
    extract_switch_lldp_profiles,
    extract_switch_local_access_policies,
    extract_switch_port_policies,
    extract_switch_qos_policies,
    extract_switch_vlan_policies,
)
from fwmigrate.vendors.fortigate.extraction.switching.switch import (
    extract_managed_switches,
    extract_virtual_switches,
)
from fwmigrate.vendors.fortigate.extraction.system.diagnostics import (
    extract_affinity_interrupts,
    extract_on_demand_sniffers,
    extract_serial_ports,
)
from fwmigrate.vendors.fortigate.extraction.system.dns import (
    extract_dns_databases,
    extract_dns_settings,
)
from fwmigrate.vendors.fortigate.extraction.system.email import extract_email_settings
from fwmigrate.vendors.fortigate.extraction.system.fortiguard import (
    extract_fortiguard_settings,
)
from fwmigrate.vendors.fortigate.extraction.system.ha import extract_ha_settings
from fwmigrate.vendors.fortigate.extraction.system.ntp import extract_ntp_settings
from fwmigrate.vendors.fortigate.extraction.system.settings import (
    extract_global_settings,
    extract_session_ttl_ports,
    extract_system_settings,
)
from fwmigrate.vendors.fortigate.extraction.system.snmp import (
    extract_snmp_communities,
    extract_snmp_sysinfo_settings,
    extract_snmp_users,
)
from fwmigrate.vendors.fortigate.extraction.system.storage import (
    extract_system_storage_entries,
)
from fwmigrate.vendors.fortigate.extraction.vpn.ike import extract_ike_settings
from fwmigrate.vendors.fortigate.extraction.wireless.controller import (
    extract_wireless_vaps,
    extract_wireless_wtps,
    extract_wtp_profiles,
)
from fwmigrate.vendors.fortigate.extraction.wireless.profiles import (
    extract_wids_profiles,
)
from fwmigrate.vendors.fortigate.model.config import FortiGateConfig


def extract_selected_sections(index: SectionIndex, config: FortiGateConfig) -> None:
    extract_authentication_rules(index, config.identity)
    extract_authentication_schemes(index, config.identity)
    extract_session_ttl_ports(index, config.system)
    extract_nac_policies(index, config.identity)
    extract_nac_settings(index, config.identity)
    extract_address6_templates(index, config.objects)
    extract_ips_settings(index, config.security)
    extract_kmip_servers(index, config.certificates)
    extract_keytabs(index, config.certificates)
    extract_router_settings(index, config.routing)
    extract_sdn_proxies(index, config.network)
    extract_on_demand_sniffers(index, config.system)
    extract_affinity_interrupts(index, config.system)
    extract_serial_ports(index, config.system)
    extract_firewall_regions(index, config.objects)
    extract_vendor_macs(index, config.objects)

    # System / HA / SNMP / DNS / NTP / FortiGuard
    extract_global_settings(index, config.system)
    extract_dns_settings(index, config.system)
    extract_dns_databases(index, config.system)
    extract_ntp_settings(index, config.system)
    extract_email_settings(index, config.system)
    extract_netflow_settings(index, config.logging)
    extract_system_settings(index, config.system)
    extract_ike_settings(index, config.vpn)
    extract_virtual_patch_profiles(index, config.security)
    extract_icap_profiles(index, config.security)
    extract_forticlient_ems_servers(index, config.identity)
    extract_ssh_configuration(index, config.certificates)
    extract_dhcp6_servers(index, config.network)
    extract_virtual_switches(index, config.switching)
    extract_physical_switches(index, config.switching)
    extract_ha_settings(index, config.system)
    extract_snmp_sysinfo_settings(index, config.system)
    extract_snmp_communities(index, config.system)
    extract_snmp_users(index, config.system)
    extract_fortiguard_settings(index, config.system)

    # Dynamic Routing & Multicast
    extract_bgp_settings(index, config.routing)
    extract_ospf_settings(index, config.routing)
    extract_ospf_ipv6_settings(index, config.routing)
    extract_rip_settings(index, config.routing)
    extract_policy_routes(index, config.routing, "router policy", "ipv4")
    extract_policy_routes(index, config.routing, "router policy6", "ipv6")
    extract_prefix_lists(index, config.routing, "router prefix-list", "ipv4")
    extract_prefix_lists(index, config.routing, "router prefix-list6", "ipv6")
    extract_route_maps(index, config.routing)
    extract_as_path_lists(index, config.routing)
    extract_community_lists(index, config.routing)
    extract_router_multicast_settings(index, config.routing)
    extract_ipam_settings(index, config.network)
    extract_fortiextenders(index, config.network)

    # Extended Policies & Shapers
    extract_proxy_policies(index, config.firewall)
    extract_proxy_addresses(index, config.objects)
    extract_auth_policies(index, config.identity)
    extract_traffic_shapers(index, config.network)
    extract_ldb_monitors(index, config.nat)

    # Security Profiles
    extract_antivirus_settings(index, config.security)
    extract_antivirus_profiles(index, config.security)
    extract_web_filter_profiles(index, config.security)
    extract_web_filter_search_engines(index, config.security)
    extract_url_filter_tables(index, config.security)
    extract_dns_domain_filter_tables(index, config.security)
    extract_web_filter_local_categories(index, config.security)
    extract_web_filter_local_ratings(index, config.security)
    extract_web_filter_overrides(index, config.security)
    extract_dns_filter_profiles(index, config.security)
    extract_application_lists(index, config.security)
    extract_file_filter_profiles(index, config.security)
    extract_email_filter_profiles(index, config.security)
    extract_voip_profiles(index, config.security)
    extract_waf_profiles(index, config.security)
    extract_ssl_ssh_profiles(index, config.security)

    # User & Auth Extensions
    extract_ldap_servers(index, config.identity)
    extract_radius_servers(index, config.identity)
    extract_tacacs_servers(index, config.identity)
    extract_fsso_servers(index, config.identity)
    extract_fsso_pollings(index, config.identity)
    extract_fortitokens(index, config.identity)
    extract_user_settings(index, config.identity)
    extract_password_policies(index, config.identity)
    extract_system_password_policies(index, config.identity)

    # WiFi, Switch & Logging
    extract_wireless_vaps(index, config.wireless)
    extract_wireless_wtps(index, config.wireless)
    extract_wtp_profiles(index, config.wireless)
    extract_wids_profiles(index, config.wireless)
    extract_managed_switches(index, config.switching)
    extract_fortilink_settings(index, config.switching)
    for syslog_name, path in (
        ("syslogd", "log syslogd setting"),
        ("syslogd2", "log syslogd2 setting"),
        ("syslogd3", "log syslogd3 setting"),
        ("syslogd4", "log syslogd4 setting"),
    ):
        extract_syslog_settings(index, config.logging, path, syslog_name)
    extract_log_memory_settings(index, config.logging)
    extract_log_disk_settings(index, config.logging)
    extract_log_settings(index, config.logging)
    extract_log_threat_weight(index, config.logging)
    extract_guest_users(index, config.identity)
    extract_switch_port_policies(index, config.switching)
    extract_switch_8021x_policies(index, config.switching)
    extract_switch_local_access_policies(index, config.switching)
    extract_switch_lldp_profiles(index, config.switching)
    extract_switch_qos_policies(index, config.switching)
    extract_switch_vlan_policies(index, config.switching)

    for store in ("local", "ca", "remote"):
        extract_certificates(index, config.certificates, store)
    extract_local_in_policies(index, config.firewall, "firewall local-in-policy", "ipv4")
    extract_local_in_policies(index, config.firewall, "firewall local-in-policy6", "ipv6")
    for target_name, path in (
        ("fortianalyzer", "log fortianalyzer setting"),
        ("fortianalyzer2", "log fortianalyzer2 setting"),
        ("fortianalyzer3", "log fortianalyzer3 setting"),
    ):
        extract_fortianalyzer_settings(index, config.logging, path, target_name)
    extract_log_fortiguard_settings(index, config.logging)
    extract_system_storage_entries(index, config.system)
    extract_saml_servers(index, config.identity)
