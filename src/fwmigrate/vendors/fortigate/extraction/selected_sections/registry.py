"""FortiGate selected section extractors grouped by configuration domain."""

from typing import TYPE_CHECKING
from ...model.identity.authentication import FGAuthenticationRule, FGAuthenticationScheme, FGAuthPolicy
from ...model.system.settings import FGSessionTTLPort, FGGlobalSettings
from ...model.identity.nac import FGNACPolicy
from ...model.security.ips import FGIPSSettings
from ...model.routing.settings import FGRouterSettings
from ...model.system.diagnostics import FGOnDemandSniffer, FGAffinityInterrupt, FGSerialPort
from ...model.objects.vendor_metadata import FGFirewallRegion, FGVendorMAC
from ...model.system.dns import FGDNSSettings
from ...model.system.snmp import FGSNMPSysinfo
from ...model.system.fortiguard import FGFortiGuard
from ...model.routing.ospf import FGOSPFv3Settings
from ...model.routing.rip import FGRIPSettings
from ...model.firewall.proxy import FGProxyPolicy
from ...model.objects.proxy_address import FGProxyAddress
from ...model.network.traffic_shaping import FGTrafficShaper
from ...model.nat.vip import FGLDBMonitor
from ...model.security.web_filter import FGWebFilterLocalCategory, FGWebFilterLocalRating, FGWebFilterOverride
from ...model.security.email_filter import FGEmailFilterProfile
from ...model.identity.user import FGUserSettings
from ...model.identity.password_policy import FGPasswordPolicy, FGSystemPasswordPolicy
from ...model.wireless.profiles import FGWirelessWIDSProfile
from ...model.logging.settings import FGLogMemorySettings, FGLogSettings
from ...model.switching.policies import FGSwitchPortPolicy, FGSwitch8021XPolicy, FGSwitchLocalAccessPolicy, FGSwitchLLDPProfile, FGSwitchQoSPolicy, FGSwitchVLANPolicy
from ...model.logging.fortiguard import FGLogFortiGuardSettings
from ...model.system.storage import FGSystemStorage
from ...model.identity.saml import FGSAMLServer
from ...model.system.settings import FGSystemSettings
from ...model.switching.local_switch import FGPhysicalSwitch
from ...model.security.web_filter import FGWebFilterSearchEngine
from ...model.security.virtual_patch import FGVirtualPatchProfile
from ..common import (
    evaluate_edit,
    iter_section_configs,
    source_model_kwargs,
)
from ..section_index import SectionIndex
if TYPE_CHECKING:
    from ..model.source import FortiGateConfig

from .shared import (
    _assign_numeric_id,
    _extract_config_settings,
    _extract_tuple_config_settings,
    _simple_edits,
)
from .objects import _extract_address6_templates
from .network import (
    _extract_aspath_lists,
    _extract_community_lists,
    _extract_dhcp6_servers,
    _extract_dns_databases,
    _extract_fortiextenders,
    _extract_fortilink_settings,
    _extract_managed_switches,
    _extract_nac_settings,
    _extract_policy_routes,
    _extract_prefix_lists,
    _extract_route_maps,
    _extract_router_bgp,
    _extract_router_multicast,
    _extract_router_ospf,
    _extract_sdn_proxy,
    _extract_system_ipam,
    _extract_virtual_switches,
    _extract_wireless_vaps,
    _extract_wireless_wtps,
    _extract_wtp_profiles,
)
from .security import (
    _extract_antivirus_profiles,
    _extract_antivirus_settings,
    _extract_application_lists,
    _extract_dns_domain_filter_tables,
    _extract_dnsfilter_profiles,
    _extract_fctems,
    _extract_file_filter_profiles,
    _extract_icap_profiles,
    _extract_local_in_policies,
    _extract_log_threat_weight,
    _extract_numbered_policies,
    _extract_ssh_proxy,
    _extract_ssl_ssh_profiles,
    _extract_urlfilter_tables,
    _extract_voip_profiles,
    _extract_waf_profiles,
    _extract_webfilter_profiles,
)
from .vpn import (
    _extract_certificates,
    _extract_kmip,
    _extract_system_ike,
)
from .system import (
    _extract_email_settings,
    _extract_fortianalyzer_setting,
    _extract_fortitokens,
    _extract_fsso_pollings,
    _extract_fsso_servers,
    _extract_guest_users,
    _extract_keytabs,
    _extract_ldap_servers,
    _extract_log_disk_settings,
    _extract_radius_servers,
    _extract_snmp_communities,
    _extract_snmp_users,
    _extract_syslog_setting,
    _extract_system_ha,
    _extract_system_netflow,
    _extract_system_ntp,
    _extract_tacacs_servers,
)
def extract_selected_sections(tree: SectionIndex, config: FortiGateConfig) -> None:
    _simple_edits(tree, config, "authentication rule", 'authentication_rules', FGAuthenticationRule)
    _simple_edits(tree, config, "authentication scheme", 'authentication_schemes', FGAuthenticationScheme)
    for source in iter_section_configs(tree, "system session-ttl"):
        for child in source.config.children:
            if child.name != "port":
                continue
            for edit in child.edits:
                evaluation = evaluate_edit("system session-ttl port", edit)
                values = source_model_kwargs(evaluation, model_type=FGSessionTTLPort, vdom=source.vdom, source_scope=source.source_scope, source_parents=source.parent_objects)
                _assign_numeric_id(values, edit.name)
                config.system.session_ttl_ports.append(FGSessionTTLPort(**values))
    _simple_edits(tree, config, "user nac-policy", "nac_policies", FGNACPolicy)
    _extract_nac_settings(tree, config)
    _extract_address6_templates(tree, config)
    _extract_config_settings(tree, config, "ips settings", "ips_settings", FGIPSSettings)
    _extract_kmip(tree, config)
    _extract_keytabs(tree, config)
    _extract_config_settings(tree, config, "router setting", "router_settings", FGRouterSettings, skip_empty=True)
    _extract_sdn_proxy(tree, config)
    _simple_edits(tree, config, "firewall on-demand-sniffer", "on_demand_sniffers", FGOnDemandSniffer)
    _simple_edits(tree, config, "system affinity-interrupt", "affinity_interrupts", FGAffinityInterrupt, numeric_id=True)
    _simple_edits(tree, config, "system serial-port", "serial_ports", FGSerialPort)
    _simple_edits(tree, config, "firewall region", "firewall_regions", FGFirewallRegion, numeric_id=True)
    _simple_edits(tree, config, "firewall vendor-mac", "vendor_macs", FGVendorMAC, numeric_id=True)

    # System / HA / SNMP / DNS / NTP / FortiGuard
    _extract_tuple_config_settings(tree, config, "system global", 'global_settings', FGGlobalSettings)
    _extract_tuple_config_settings(tree, config, "system dns", 'dns_settings', FGDNSSettings)
    _extract_dns_databases(tree, config)
    _extract_system_ntp(tree, config)
    _extract_email_settings(tree, config)
    _extract_system_netflow(tree, config)
    _extract_config_settings(tree, config, "system settings", "system_settings", FGSystemSettings)
    _extract_system_ike(tree, config)
    _simple_edits(tree, config, "virtual-patch profile", "virtual_patch_profiles", FGVirtualPatchProfile)
    _extract_icap_profiles(tree, config)
    _extract_fctems(tree, config)
    _extract_ssh_proxy(tree, config)
    _extract_dhcp6_servers(tree, config)
    _extract_virtual_switches(tree, config)
    _simple_edits(tree, config, "system physical-switch", "physical_switches", FGPhysicalSwitch)
    _extract_system_ha(tree, config)
    _extract_config_settings(tree, config, "system snmp sysinfo", "snmp_sysinfo", FGSNMPSysinfo)
    _extract_snmp_communities(tree, config)
    _extract_snmp_users(tree, config)
    _extract_config_settings(tree, config, "system fortiguard", "fortiguard", FGFortiGuard)

    # Dynamic Routing & Multicast
    _extract_router_bgp(tree, config)
    _extract_router_ospf(tree, config)
    _extract_config_settings(tree, config, "router ospf6", 'ospf_ipv6_settings', FGOSPFv3Settings, skip_empty=True)
    _extract_config_settings(tree, config, "router rip", 'rip_settings', FGRIPSettings, skip_empty=True)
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
    _extract_numbered_policies(tree, config, "firewall proxy-policy", "proxy_policies", FGProxyPolicy)
    _simple_edits(tree, config, "firewall proxy-address", "proxy_addresses", FGProxyAddress)
    _extract_numbered_policies(tree, config, "firewall auth-policy", "auth_policies", FGAuthPolicy)
    _simple_edits(tree, config, "firewall shaper traffic-shaper", "traffic_shapers", FGTrafficShaper)
    _simple_edits(tree, config, "firewall ldb-monitor", "ldb_monitors", FGLDBMonitor)

    # Security Profiles
    _extract_antivirus_settings(tree, config)
    _extract_antivirus_profiles(tree, config)
    _extract_webfilter_profiles(tree, config)
    _simple_edits(tree, config, "webfilter search-engine", 'web_filter_search_engines', FGWebFilterSearchEngine)
    _extract_urlfilter_tables(tree, config)
    _extract_dns_domain_filter_tables(tree, config)
    _simple_edits(tree, config, "webfilter ftgd-local-cat", 'web_filter_local_categories', FGWebFilterLocalCategory)
    _simple_edits(tree, config, "webfilter ftgd-local-rating", 'web_filter_local_ratings', FGWebFilterLocalRating, id_field="url")
    _simple_edits(tree, config, "webfilter override", 'web_filter_overrides', FGWebFilterOverride, numeric_id=True)
    _extract_dnsfilter_profiles(tree, config)
    _extract_application_lists(tree, config)
    _extract_file_filter_profiles(tree, config)
    _simple_edits(tree, config, "emailfilter profile", 'email_filter_profiles', FGEmailFilterProfile)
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
    _extract_config_settings(tree, config, "user setting", "user_settings", FGUserSettings)
    _simple_edits(tree, config, "user password-policy", "password_policies", FGPasswordPolicy)
    _extract_config_settings(tree, config, "system password-policy", "system_password_policies", FGSystemPasswordPolicy)

    # WiFi, Switch & Logging
    _extract_wireless_vaps(tree, config)
    _extract_wireless_wtps(tree, config)
    _extract_wtp_profiles(tree, config)
    _simple_edits(tree, config, "wireless-controller wids-profile", "wids_profiles", FGWirelessWIDSProfile)
    _extract_managed_switches(tree, config)
    _extract_fortilink_settings(tree, config)
    for syslog_name, path in (
        ("syslogd", "log syslogd setting"),
        ("syslogd2", "log syslogd2 setting"),
        ("syslogd3", "log syslogd3 setting"),
        ("syslogd4", "log syslogd4 setting"),
    ):
        _extract_syslog_setting(tree, config, path, syslog_name)
    _extract_config_settings(tree, config, "log memory setting", "log_memory_settings", FGLogMemorySettings)
    _extract_log_disk_settings(tree, config)
    _extract_config_settings(tree, config, "log setting", "log_settings", FGLogSettings)
    _extract_log_threat_weight(tree, config)
    _extract_guest_users(tree, config)
    _simple_edits(tree, config, "switch-controller port-policy", "switch_port_policies", FGSwitchPortPolicy)
    _simple_edits(tree, config, "switch-controller security-policy 802-1X", "switch_8021x_policies", FGSwitch8021XPolicy)
    _simple_edits(tree, config, "switch-controller security-policy local-access", "switch_local_access_policies", FGSwitchLocalAccessPolicy)
    _simple_edits(tree, config, "switch-controller lldp-profile", "switch_lldp_profiles", FGSwitchLLDPProfile)
    _simple_edits(tree, config, "switch-controller qos qos-policy", "switch_qos_policies", FGSwitchQoSPolicy)
    _simple_edits(tree, config, "switch-controller vlan-policy", "switch_vlan_policies", FGSwitchVLANPolicy)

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
    _extract_config_settings(tree, config, "log fortiguard setting", "log_fortiguard_settings", FGLogFortiGuardSettings)
    _simple_edits(tree, config, "system storage", 'system_storage_entries', FGSystemStorage)
    _simple_edits(tree, config, "user saml", "saml_servers", FGSAMLServer)

