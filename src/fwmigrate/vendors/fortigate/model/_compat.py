from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING

from ._collections import COLLECTION_DOMAINS

if TYPE_CHECKING:
    from .automation.stitch import (
        FGAutomationAction,
        FGAutomationStitch,
        FGAutomationTrigger,
    )
    from .certificates.kerberos import FGKerberosKeytab
    from .certificates.kmip import FGKMIPServer
    from .certificates.ssh import FGSSHLocalCredential, FGSSHSetting
    from .firewall.dos import FGDoSPolicy
    from .firewall.local_in import FGLocalInPolicy
    from .firewall.multicast import FGMulticastPolicy
    from .firewall.policy import FGFirewallPolicy, FGSecurityPolicy
    from .firewall.proxy import FGProxyPolicy
    from .firewall.session_helper import FGSessionHelper
    from .identity.authentication import (
        FGAuthenticationRule,
        FGAuthenticationScheme,
        FGAuthPolicy,
    )
    from .identity.endpoint import FGFCTEMSEntry
    from .identity.fortitoken import FGFortiToken
    from .identity.fsso import FGFSSOGroup, FGFSSOPollingEntry, FGFSSOServer
    from .identity.ldap import FGLDAPServer
    from .identity.nac import FGNACPolicy
    from .identity.password_policy import FGPasswordPolicy, FGSystemPasswordPolicy
    from .identity.radius import FGRADIUSServer
    from .identity.saml import FGSAMLServer
    from .identity.tacacs import FGTACACSServer
    from .identity.user import FGLocalUser, FGUserGroup, FGGuestUser, FGUserSettings
    from .logging.fortianalyzer import FGFortiAnalyzerSettings
    from .logging.fortiguard import FGLogFortiGuardSettings
    from .logging.netflow import FGSystemNetflow
    from .logging.settings import FGLogDiskSettings, FGLogMemorySettings, FGLogSettings
    from .logging.syslog import FGSyslogSettings
    from .logging.threat_weight import FGLogThreatWeight
    from .nat.central_snat import FGCentralSNAT
    from .nat.vip import FGLDBMonitor
    from .network.fortiextender import FGFortiExtender
    from .network.interface import FGInterface
    from .network.ipam import FGSystemIPAM
    from .network.sdn import FGSDNProxy
    from .network.sdwan import FGSDWANSettings
    from .network.traffic_shaping import (
        FGPerIPShaper,
        FGShapingPolicy,
        FGShapingProfile,
        FGTrafficClass,
        FGTrafficShaper,
    )
    from .network.zone import FGZone
    from .objects.address import (
        FGAddress,
        FGAddressGroup,
        FGMulticastAddress,
        FGWildcardFQDN,
    )
    from .objects.address_templates import FGAddress6Template
    from .objects.external_resource import FGExternalResource
    from .objects.internet_service import FGInternetServiceCustom, FGInternetServiceName
    from .objects.proxy_address import FGProxyAddress
    from .objects.schedule import FGOneTimeSchedule, FGRecurringSchedule, FGScheduleGroup
    from .objects.service import FGService, FGServiceCategory, FGServiceGroup
    from .objects.vendor_metadata import FGFirewallRegion, FGVendorMAC
    from .routing.bgp import FGBGPSettings
    from .routing.filters import (
        FGASPathList,
        FGCommunityList,
        FGPrefixList,
        FGRouteMap,
        FGRouterAccessList,
    )
    from .routing.multicast import FGRouterMulticast
    from .routing.ospf import FGOSPFSettings, FGOSPFv3Settings
    from .routing.policy_route import FGPolicyRoute
    from .routing.rip import FGRIPSettings
    from .routing.settings import FGRouterSettings
    from .routing.static_route import FGStaticRoute
    from .security.antivirus import FGAntivirusProfile, FGAntivirusSettings
    from .security.application_control import FGApplicationList
    from .security.dlp import FGDLPRecord
    from .security.dns_filter import FGDNSDomainFilterTable, FGDNSFilterProfile
    from .security.email_filter import FGEmailFilterProfile
    from .security.file_filter import FGFileFilterProfile
    from .security.icap import FGICAPProfile
    from .security.ips import FGIPSDoSProfile, FGIPSSensor, FGIPSSettings
    from .security.profile_group import FGProfileGroup
    from .security.protocol_options import FGProtocolOptionsProfile
    from .security.ssl_ssh import FGSSLSSHProfile
    from .security.virtual_patch import FGVirtualPatchProfile
    from .security.voip import FGVoIPProfile
    from .security.waf import FGWAFProfile
    from .security.web_filter import (
        FGURLFilterTable,
        FGWebFilterLocalCategory,
        FGWebFilterLocalRating,
        FGWebFilterOverride,
        FGWebFilterProfile,
        FGWebFilterSearchEngine,
    )
    from .switching.fortilink import FGFortiLinkSettings
    from .switching.local_switch import FGPhysicalSwitch, FGSoftwareSwitch, FGVirtualSwitch
    from .switching.managed_switch import FGManagedSwitch
    from .switching.policies import (
        FGSwitch8021XPolicy,
        FGSwitchLLDPProfile,
        FGSwitchLocalAccessPolicy,
        FGSwitchPortPolicy,
        FGSwitchQoSPolicy,
        FGSwitchVLANPolicy,
    )
    from .system.administration import FGAdministrator, FGAdminProfile
    from .system.diagnostics import FGAffinityInterrupt, FGOnDemandSniffer, FGSerialPort
    from .system.dns import FGDNSDatabase, FGDNSSettings
    from .system.email import FGEmailAlertSettings, FGEmailServer
    from .system.fortiguard import FGFortiGuard
    from .system.ha import FGHASettings
    from .system.ntp import FGNTPSettings
    from .system.settings import FGSessionTTLPort, FGGlobalSettings, FGSystemSettings
    from .system.snmp import FGSNMPCommunity, FGSNMPSysinfo, FGSNMPUser
    from .system.storage import FGSystemStorage
    from .vpn.ike import FGIKESettings
    from .vpn.ipsec import (
        FGIPsecPhase1,
        FGIPsecPhase2,
        FGIPsecPolicyPhase1,
        FGIPsecPolicyPhase2,
    )
    from .vpn.ssl_vpn import (
        FGSSLVPNClient,
        FGSSLVPNHostCheckSoftware,
        FGSSLVPNPortal,
        FGSSLVPNRealm,
        FGSSLVPNSettings,
        FGSSLVPNUserBookmark,
        FGSSLVPNUserGroupBookmark,
    )
    from .wireless.controller import FGWirelessVAP, FGWirelessWTP
    from .wireless.profiles import FGWirelessWIDSProfile, FGWirelessWTPProfile
    from .nat.config import VIPObject, VIPGroupObject, IPPoolObject
    from .network.config import DHCPServerObject


def adapt_flat_collections(value):
    """Translate unambiguous legacy constructor fields into domain inputs."""
    if not isinstance(value, Mapping):
        return value
    result = dict(value)
    flat = {}
    if isinstance(result.get("certificates"), (list, tuple)):
        flat["certificates"] = result.pop("certificates")
    for field in COLLECTION_DOMAINS:
        if field in result and field != "certificates":
            flat[field] = result.pop(field)
    grouped = {}
    for field, items in flat.items():
        domain = COLLECTION_DOMAINS[field]
        if domain in result:
            raise ValueError(f"Cannot combine flat {field!r} with domain {domain!r}")
        grouped.setdefault(domain, {})[field] = items
    result.update(grouped)
    return result


class FlatConfigAccessors:
    """Temporary Phase 5 readers for existing flat collection callers."""

    @property
    def interfaces(self) -> list[FGInterface]:
        return self.network.interfaces

    @property
    def software_switches(self) -> list[FGSoftwareSwitch]:
        return self.switching.software_switches

    @property
    def multicast_addresses(self) -> list[FGMulticastAddress]:
        return self.objects.multicast_addresses

    @property
    def multicast_policies(self) -> list[FGMulticastPolicy]:
        return self.firewall.multicast_policies

    @property
    def dlp_profiles(self) -> list[FGDLPRecord]:
        return self.security.dlp_profiles

    @property
    def dlp_dependencies(self) -> list[FGDLPRecord]:
        return self.security.dlp_dependencies

    @property
    def automation_triggers(self) -> list[FGAutomationTrigger]:
        return self.automation.automation_triggers

    @property
    def automation_actions(self) -> list[FGAutomationAction]:
        return self.automation.automation_actions

    @property
    def automation_stitches(self) -> list[FGAutomationStitch]:
        return self.automation.automation_stitches

    @property
    def zones(self) -> list[FGZone]:
        return self.network.zones

    @property
    def addresses(self) -> list[FGAddress]:
        return self.objects.addresses

    @property
    def address_groups(self) -> list[FGAddressGroup]:
        return self.objects.address_groups

    @property
    def wildcard_fqdns(self) -> list[FGWildcardFQDN]:
        return self.objects.wildcard_fqdns

    @property
    def services(self) -> list[FGService]:
        return self.objects.services

    @property
    def service_groups(self) -> list[FGServiceGroup]:
        return self.objects.service_groups

    @property
    def schedule_groups(self) -> list[FGScheduleGroup]:
        return self.objects.schedule_groups

    @property
    def one_time_schedules(self) -> list[FGOneTimeSchedule]:
        return self.objects.one_time_schedules

    @property
    def recurring_schedules(self) -> list[FGRecurringSchedule]:
        return self.objects.recurring_schedules

    @property
    def ip_pools(self) -> list[IPPoolObject]:
        return self.nat.ip_pools

    @property
    def vips(self) -> list[VIPObject]:
        return self.nat.vips

    @property
    def vip_groups(self) -> list[VIPGroupObject]:
        return self.nat.vip_groups

    @property
    def firewall_policies(self) -> list[FGFirewallPolicy]:
        return self.firewall.firewall_policies

    @property
    def central_snat_rules(self) -> list[FGCentralSNAT]:
        return self.nat.central_snat_rules

    @property
    def security_policies(self) -> list[FGSecurityPolicy]:
        return self.firewall.security_policies

    @property
    def protocol_options_profiles(self) -> list[FGProtocolOptionsProfile]:
        return self.security.protocol_options_profiles

    @property
    def per_ip_shapers(self) -> list[FGPerIPShaper]:
        return self.network.per_ip_shapers

    @property
    def shaping_policies(self) -> list[FGShapingPolicy]:
        return self.network.shaping_policies

    @property
    def shaping_profiles(self) -> list[FGShapingProfile]:
        return self.network.shaping_profiles

    @property
    def traffic_classes(self) -> list[FGTrafficClass]:
        return self.network.traffic_classes

    @property
    def dos_policies(self) -> list[FGDoSPolicy]:
        return self.firewall.dos_policies

    @property
    def ips_dos_profiles(self) -> list[FGIPSDoSProfile]:
        return self.security.ips_dos_profiles

    @property
    def internet_service_names(self) -> list[FGInternetServiceName]:
        return self.objects.internet_service_names

    @property
    def custom_internet_services(self) -> list[FGInternetServiceCustom]:
        return self.objects.custom_internet_services

    @property
    def session_helpers(self) -> list[FGSessionHelper]:
        return self.firewall.session_helpers

    @property
    def authentication_rules(self) -> list[FGAuthenticationRule]:
        return self.identity.authentication_rules

    @property
    def authentication_schemes(self) -> list[FGAuthenticationScheme]:
        return self.identity.authentication_schemes

    @property
    def session_ttl_ports(self) -> list[FGSessionTTLPort]:
        return self.system.session_ttl_ports

    @property
    def nac_policies(self) -> list[FGNACPolicy]:
        return self.identity.nac_policies

    @property
    def address_templates_ipv6(self) -> list[FGAddress6Template]:
        return self.objects.address_templates_ipv6

    @property
    def ips_settings(self) -> list[FGIPSSettings]:
        return self.security.ips_settings

    @property
    def kmip_servers(self) -> list[FGKMIPServer]:
        return self.certificates.kmip_servers

    @property
    def kerberos_keytabs(self) -> list[FGKerberosKeytab]:
        return self.certificates.kerberos_keytabs

    @property
    def router_settings(self) -> list[FGRouterSettings]:
        return self.routing.router_settings

    @property
    def sdn_proxies(self) -> list[FGSDNProxy]:
        return self.network.sdn_proxies

    @property
    def on_demand_sniffers(self) -> list[FGOnDemandSniffer]:
        return self.system.on_demand_sniffers

    @property
    def affinity_interrupts(self) -> list[FGAffinityInterrupt]:
        return self.system.affinity_interrupts

    @property
    def serial_ports(self) -> list[FGSerialPort]:
        return self.system.serial_ports

    @property
    def firewall_regions(self) -> list[FGFirewallRegion]:
        return self.objects.firewall_regions

    @property
    def vendor_macs(self) -> list[FGVendorMAC]:
        return self.objects.vendor_macs

    @property
    def static_routes(self) -> list[FGStaticRoute]:
        return self.routing.static_routes

    @property
    def router_access_lists(self) -> list[FGRouterAccessList]:
        return self.routing.router_access_lists

    @property
    def dns_databases(self) -> list[FGDNSDatabase]:
        return self.system.dns_databases

    @property
    def ipsec_phase1(self) -> list[FGIPsecPhase1]:
        return self.vpn.ipsec_phase1

    @property
    def ipsec_policy_phase1(self) -> list[FGIPsecPolicyPhase1]:
        return self.vpn.ipsec_policy_phase1

    @property
    def ipsec_phase2(self) -> list[FGIPsecPhase2]:
        return self.vpn.ipsec_phase2

    @property
    def ipsec_policy_phase2(self) -> list[FGIPsecPolicyPhase2]:
        return self.vpn.ipsec_policy_phase2

    @property
    def dhcp_servers(self) -> list[DHCPServerObject]:
        return self.network.dhcp_servers

    @property
    def sdwan_settings(self) -> list[FGSDWANSettings]:
        return self.network.sdwan_settings

    @property
    def virtual_wan_links(self) -> list[FGSDWANSettings]:
        return self.network.virtual_wan_links

    @property
    def ips_sensors(self) -> list[FGIPSSensor]:
        return self.security.ips_sensors

    @property
    def profile_groups(self) -> list[FGProfileGroup]:
        return self.security.profile_groups

    @property
    def ssl_vpn_settings(self) -> list[FGSSLVPNSettings]:
        return self.vpn.ssl_vpn_settings

    @property
    def ssl_vpn_realms(self) -> list[FGSSLVPNRealm]:
        return self.vpn.ssl_vpn_realms

    @property
    def ssl_vpn_clients(self) -> list[FGSSLVPNClient]:
        return self.vpn.ssl_vpn_clients

    @property
    def ssl_vpn_user_bookmarks(self) -> list[FGSSLVPNUserBookmark]:
        return self.vpn.ssl_vpn_user_bookmarks

    @property
    def ssl_vpn_user_group_bookmarks(self) -> list[FGSSLVPNUserGroupBookmark]:
        return self.vpn.ssl_vpn_user_group_bookmarks

    @property
    def ssl_vpn_portals(self) -> list[FGSSLVPNPortal]:
        return self.vpn.ssl_vpn_portals

    @property
    def ssl_vpn_host_check_software(self) -> list[FGSSLVPNHostCheckSoftware]:
        return self.vpn.ssl_vpn_host_check_software

    @property
    def local_users(self) -> list[FGLocalUser]:
        return self.identity.local_users

    @property
    def user_groups(self) -> list[FGUserGroup]:
        return self.identity.user_groups

    @property
    def fsso_groups(self) -> list[FGFSSOGroup]:
        return self.identity.fsso_groups

    @property
    def service_categories(self) -> list[FGServiceCategory]:
        return self.objects.service_categories

    @property
    def administrators(self) -> list[FGAdministrator]:
        return self.system.administrators

    @property
    def admin_profiles(self) -> list[FGAdminProfile]:
        return self.system.admin_profiles

    @property
    def external_resources(self) -> list[FGExternalResource]:
        return self.objects.external_resources

    @property
    def global_settings(self) -> tuple[FGGlobalSettings, ...]:
        return self.system.global_settings

    @global_settings.setter
    def global_settings(self, value: tuple[FGGlobalSettings, ...]) -> None:
        self.system.global_settings = value

    @property
    def system_settings(self) -> list[FGSystemSettings]:
        return self.system.system_settings

    @property
    def ike_settings(self) -> list[FGIKESettings]:
        return self.vpn.ike_settings

    @property
    def dns_settings(self) -> tuple[FGDNSSettings, ...]:
        return self.system.dns_settings

    @dns_settings.setter
    def dns_settings(self, value: tuple[FGDNSSettings, ...]) -> None:
        self.system.dns_settings = value

    @property
    def email_alert_settings(self) -> list[FGEmailAlertSettings]:
        return self.system.email_alert_settings

    @property
    def email_servers(self) -> list[FGEmailServer]:
        return self.system.email_servers

    @property
    def ntp_settings(self) -> tuple[FGNTPSettings, ...]:
        return self.system.ntp_settings

    @ntp_settings.setter
    def ntp_settings(self, value: tuple[FGNTPSettings, ...]) -> None:
        self.system.ntp_settings = value

    @property
    def ha_settings(self) -> list[FGHASettings]:
        return self.system.ha_settings

    @property
    def snmp_sysinfo(self) -> list[FGSNMPSysinfo]:
        return self.system.snmp_sysinfo

    @property
    def snmp_communities(self) -> list[FGSNMPCommunity]:
        return self.system.snmp_communities

    @property
    def snmp_users(self) -> list[FGSNMPUser]:
        return self.system.snmp_users

    @property
    def fortiguard(self) -> list[FGFortiGuard]:
        return self.system.fortiguard

    @property
    def bgp_settings(self) -> list[FGBGPSettings]:
        return self.routing.bgp_settings

    @property
    def ospf_settings(self) -> list[FGOSPFSettings]:
        return self.routing.ospf_settings

    @property
    def ospf_ipv6_settings(self) -> list[FGOSPFv3Settings]:
        return self.routing.ospf_ipv6_settings

    @property
    def rip_settings(self) -> list[FGRIPSettings]:
        return self.routing.rip_settings

    @property
    def policy_routes(self) -> list[FGPolicyRoute]:
        return self.routing.policy_routes

    @property
    def prefix_lists(self) -> list[FGPrefixList]:
        return self.routing.prefix_lists

    @property
    def route_maps(self) -> list[FGRouteMap]:
        return self.routing.route_maps

    @property
    def as_path_lists(self) -> list[FGASPathList]:
        return self.routing.as_path_lists

    @property
    def community_lists(self) -> list[FGCommunityList]:
        return self.routing.community_lists

    @property
    def router_multicast(self) -> list[FGRouterMulticast]:
        return self.routing.router_multicast

    @property
    def ipam_settings(self) -> list[FGSystemIPAM]:
        return self.network.ipam_settings

    @property
    def netflow_settings(self) -> list[FGSystemNetflow]:
        return self.logging.netflow_settings

    @property
    def virtual_switches(self) -> list[FGVirtualSwitch]:
        return self.switching.virtual_switches

    @property
    def physical_switches(self) -> list[FGPhysicalSwitch]:
        return self.switching.physical_switches

    @property
    def fortiextenders(self) -> list[FGFortiExtender]:
        return self.network.fortiextenders

    @property
    def proxy_policies(self) -> list[FGProxyPolicy]:
        return self.firewall.proxy_policies

    @property
    def proxy_addresses(self) -> list[FGProxyAddress]:
        return self.objects.proxy_addresses

    @property
    def auth_policies(self) -> list[FGAuthPolicy]:
        return self.identity.auth_policies

    @property
    def traffic_shapers(self) -> list[FGTrafficShaper]:
        return self.network.traffic_shapers

    @property
    def ldb_monitors(self) -> list[FGLDBMonitor]:
        return self.nat.ldb_monitors

    @property
    def antivirus_profiles(self) -> list[FGAntivirusProfile]:
        return self.security.antivirus_profiles

    @property
    def antivirus_settings(self) -> list[FGAntivirusSettings]:
        return self.security.antivirus_settings

    @property
    def web_filter_profiles(self) -> list[FGWebFilterProfile]:
        return self.security.web_filter_profiles

    @property
    def web_filter_search_engines(self) -> list[FGWebFilterSearchEngine]:
        return self.security.web_filter_search_engines

    @property
    def icap_profiles(self) -> list[FGICAPProfile]:
        return self.security.icap_profiles

    @property
    def virtual_patch_profiles(self) -> list[FGVirtualPatchProfile]:
        return self.security.virtual_patch_profiles

    @property
    def forticlient_ems_entries(self) -> list[FGFCTEMSEntry]:
        return self.identity.forticlient_ems_entries

    @property
    def ssh_settings(self) -> list[FGSSHSetting]:
        return self.certificates.ssh_settings

    @property
    def ssh_local_cas(self) -> list[FGSSHLocalCredential]:
        return self.certificates.ssh_local_cas

    @property
    def ssh_local_keys(self) -> list[FGSSHLocalCredential]:
        return self.certificates.ssh_local_keys

    @property
    def url_filter_tables(self) -> list[FGURLFilterTable]:
        return self.security.url_filter_tables

    @property
    def dns_domain_filter_tables(self) -> list[FGDNSDomainFilterTable]:
        return self.security.dns_domain_filter_tables

    @property
    def web_filter_local_categories(self) -> list[FGWebFilterLocalCategory]:
        return self.security.web_filter_local_categories

    @property
    def web_filter_local_ratings(self) -> list[FGWebFilterLocalRating]:
        return self.security.web_filter_local_ratings

    @property
    def web_filter_overrides(self) -> list[FGWebFilterOverride]:
        return self.security.web_filter_overrides

    @property
    def dns_filter_profiles(self) -> list[FGDNSFilterProfile]:
        return self.security.dns_filter_profiles

    @property
    def application_lists(self) -> list[FGApplicationList]:
        return self.security.application_lists

    @property
    def file_filter_profiles(self) -> list[FGFileFilterProfile]:
        return self.security.file_filter_profiles

    @property
    def email_filter_profiles(self) -> list[FGEmailFilterProfile]:
        return self.security.email_filter_profiles

    @property
    def voip_profiles(self) -> list[FGVoIPProfile]:
        return self.security.voip_profiles

    @property
    def waf_profiles(self) -> list[FGWAFProfile]:
        return self.security.waf_profiles

    @property
    def ssl_ssh_profiles(self) -> list[FGSSLSSHProfile]:
        return self.security.ssl_ssh_profiles

    @property
    def ldap_servers(self) -> list[FGLDAPServer]:
        return self.identity.ldap_servers

    @property
    def radius_servers(self) -> list[FGRADIUSServer]:
        return self.identity.radius_servers

    @property
    def tacacs_servers(self) -> list[FGTACACSServer]:
        return self.identity.tacacs_servers

    @property
    def fsso_servers(self) -> list[FGFSSOServer]:
        return self.identity.fsso_servers

    @property
    def fsso_polling_entries(self) -> list[FGFSSOPollingEntry]:
        return self.identity.fsso_polling_entries

    @property
    def fortitokens(self) -> list[FGFortiToken]:
        return self.identity.fortitokens

    @property
    def user_settings(self) -> list[FGUserSettings]:
        return self.identity.user_settings

    @property
    def password_policies(self) -> list[FGPasswordPolicy]:
        return self.identity.password_policies

    @property
    def system_password_policies(self) -> list[FGSystemPasswordPolicy]:
        return self.identity.system_password_policies

    @property
    def wireless_vaps(self) -> list[FGWirelessVAP]:
        return self.wireless.wireless_vaps

    @property
    def wireless_wtps(self) -> list[FGWirelessWTP]:
        return self.wireless.wireless_wtps

    @property
    def wtp_profiles(self) -> list[FGWirelessWTPProfile]:
        return self.wireless.wtp_profiles

    @property
    def wids_profiles(self) -> list[FGWirelessWIDSProfile]:
        return self.wireless.wids_profiles

    @property
    def managed_switches(self) -> list[FGManagedSwitch]:
        return self.switching.managed_switches

    @managed_switches.setter
    def managed_switches(self, value: list[FGManagedSwitch]) -> None:
        self.switching.managed_switches = value

    @property
    def fortilink_settings(self) -> list[FGFortiLinkSettings]:
        return self.switching.fortilink_settings

    @property
    def syslog_settings(self) -> list[FGSyslogSettings]:
        return self.logging.syslog_settings

    @property
    def log_memory_settings(self) -> list[FGLogMemorySettings]:
        return self.logging.log_memory_settings

    @property
    def log_disk_settings(self) -> list[FGLogDiskSettings]:
        return self.logging.log_disk_settings

    @property
    def log_settings(self) -> list[FGLogSettings]:
        return self.logging.log_settings

    @property
    def log_threat_weights(self) -> list[FGLogThreatWeight]:
        return self.logging.log_threat_weights

    @property
    def guest_users(self) -> list[FGGuestUser]:
        return self.identity.guest_users

    @property
    def switch_port_policies(self) -> list[FGSwitchPortPolicy]:
        return self.switching.switch_port_policies

    @property
    def switch_8021x_policies(self) -> list[FGSwitch8021XPolicy]:
        return self.switching.switch_8021x_policies

    @property
    def switch_local_access_policies(self) -> list[FGSwitchLocalAccessPolicy]:
        return self.switching.switch_local_access_policies

    @property
    def switch_lldp_profiles(self) -> list[FGSwitchLLDPProfile]:
        return self.switching.switch_lldp_profiles

    @property
    def switch_qos_policies(self) -> list[FGSwitchQoSPolicy]:
        return self.switching.switch_qos_policies

    @property
    def switch_vlan_policies(self) -> list[FGSwitchVLANPolicy]:
        return self.switching.switch_vlan_policies

    @property
    def local_in_policies(self) -> list[FGLocalInPolicy]:
        return self.firewall.local_in_policies

    @property
    def fortianalyzer_settings(self) -> list[FGFortiAnalyzerSettings]:
        return self.logging.fortianalyzer_settings

    @property
    def log_fortiguard_settings(self) -> list[FGLogFortiGuardSettings]:
        return self.logging.log_fortiguard_settings

    @property
    def system_storage_entries(self) -> list[FGSystemStorage]:
        return self.system.system_storage_entries

    @property
    def saml_servers(self) -> list[FGSAMLServer]:
        return self.identity.saml_servers
