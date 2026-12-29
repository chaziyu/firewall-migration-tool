from __future__ import annotations

from collections.abc import Mapping
from typing import Annotated

from pydantic import BaseModel, Field, model_validator

from .automation.stitch import (
    FGAutomationAction,
    FGAutomationStitch,
    FGAutomationTrigger,
)
from .certificates.certificate import FGCertificate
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
from .nat.ip_pool import FGIPPool
from .nat.ip_pool_ipv6 import FGIPv6Pool
from .nat.vip import FGVIP, FGLDBMonitor, FGVIPGroup
from .nat.vip_ipv6 import FGIPv6VIP, FGIPv6VIPGroup
from .network.dhcp import FGDHCPServer
from .network.dhcp_ipv6 import FGDHCPv6Server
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


VIPObject = Annotated[FGVIP | FGIPv6VIP, Field(discriminator="address_family")]
VIPGroupObject = Annotated[FGVIPGroup | FGIPv6VIPGroup, Field(discriminator="address_family")]
IPPoolObject = Annotated[FGIPPool | FGIPv6Pool, Field(discriminator="address_family")]
DHCPServerObject = Annotated[FGDHCPServer | FGDHCPv6Server, Field(discriminator="address_family")]


class FortiGateConfig(BaseModel):
    """Aggregate of extracted FortiGate source objects."""

    @model_validator(mode="before")
    @classmethod
    def reject_split_family_collections(cls, value):
        if isinstance(value, Mapping):
            retired = {"vips_ipv6", "vip_groups_ipv6", "ip_pools_ipv6", "dhcp_servers_ipv6"} & value.keys()
            if retired:
                raise ValueError(f"Use canonical family collections instead of {', '.join(sorted(retired))}")
        return value

    interfaces: list[FGInterface] = Field(default_factory=list)
    software_switches: list[FGSoftwareSwitch] = Field(default_factory=list)
    multicast_addresses: list[FGMulticastAddress] = Field(default_factory=list)
    multicast_policies: list[FGMulticastPolicy] = Field(default_factory=list)
    dlp_profiles: list[FGDLPRecord] = Field(default_factory=list)
    dlp_dependencies: list[FGDLPRecord] = Field(default_factory=list)
    automation_triggers: list[FGAutomationTrigger] = Field(default_factory=list)
    automation_actions: list[FGAutomationAction] = Field(default_factory=list)
    automation_stitches: list[FGAutomationStitch] = Field(default_factory=list)

    zones: list[FGZone] = Field(default_factory=list)

    addresses: list[FGAddress] = Field(default_factory=list)
    address_groups: list[FGAddressGroup] = Field(default_factory=list)
    wildcard_fqdns: list[FGWildcardFQDN] = Field(default_factory=list)

    services: list[FGService] = Field(default_factory=list)
    service_groups: list[FGServiceGroup] = Field(default_factory=list)

    schedule_groups: list[FGScheduleGroup] = Field(default_factory=list)
    one_time_schedules: list[FGOneTimeSchedule] = Field(default_factory=list)
    recurring_schedules: list[FGRecurringSchedule] = Field(default_factory=list)

    ip_pools: list[IPPoolObject] = Field(default_factory=list)

    vips: list[VIPObject] = Field(default_factory=list)
    vip_groups: list[VIPGroupObject] = Field(default_factory=list)

    firewall_policies: list[FGFirewallPolicy] = Field(default_factory=list)
    central_snat_rules: list[FGCentralSNAT] = Field(default_factory=list)
    security_policies: list[FGSecurityPolicy] = Field(default_factory=list)
    protocol_options_profiles: list[FGProtocolOptionsProfile] = Field(default_factory=list)
    per_ip_shapers: list[FGPerIPShaper] = Field(default_factory=list)
    shaping_policies: list[FGShapingPolicy] = Field(default_factory=list)
    shaping_profiles: list[FGShapingProfile] = Field(default_factory=list)
    traffic_classes: list[FGTrafficClass] = Field(default_factory=list)
    dos_policies: list[FGDoSPolicy] = Field(default_factory=list)
    ips_dos_profiles: list[FGIPSDoSProfile] = Field(default_factory=list)
    internet_service_names: list[FGInternetServiceName] = Field(default_factory=list)
    custom_internet_services: list[FGInternetServiceCustom] = Field(default_factory=list)
    session_helpers: list[FGSessionHelper] = Field(default_factory=list)
    authentication_rules: list[FGAuthenticationRule] = Field(default_factory=list)
    authentication_schemes: list[FGAuthenticationScheme] = Field(default_factory=list)
    session_ttl_ports: list[FGSessionTTLPort] = Field(default_factory=list)
    nac_policies: list[FGNACPolicy] = Field(default_factory=list)
    address_templates_ipv6: list[FGAddress6Template] = Field(default_factory=list)
    ips_settings: list[FGIPSSettings] = Field(default_factory=list)
    kmip_servers: list[FGKMIPServer] = Field(default_factory=list)
    kerberos_keytabs: list[FGKerberosKeytab] = Field(default_factory=list)
    router_settings: list[FGRouterSettings] = Field(default_factory=list)
    sdn_proxies: list[FGSDNProxy] = Field(default_factory=list)
    on_demand_sniffers: list[FGOnDemandSniffer] = Field(default_factory=list)
    affinity_interrupts: list[FGAffinityInterrupt] = Field(default_factory=list)
    serial_ports: list[FGSerialPort] = Field(default_factory=list)
    firewall_regions: list[FGFirewallRegion] = Field(default_factory=list)
    vendor_macs: list[FGVendorMAC] = Field(default_factory=list)

    static_routes: list[FGStaticRoute] = Field(default_factory=list)
    router_access_lists: list[FGRouterAccessList] = Field(default_factory=list)
    dns_databases: list[FGDNSDatabase] = Field(default_factory=list)

    ipsec_phase1: list[FGIPsecPhase1] = Field(default_factory=list)
    ipsec_policy_phase1: list[FGIPsecPolicyPhase1] = Field(default_factory=list)
    ipsec_phase2: list[FGIPsecPhase2] = Field(default_factory=list)
    ipsec_policy_phase2: list[FGIPsecPolicyPhase2] = Field(default_factory=list)

    dhcp_servers: list[DHCPServerObject] = Field(default_factory=list)

    sdwan_settings: list[FGSDWANSettings] = Field(default_factory=list)
    virtual_wan_links: list[FGSDWANSettings] = Field(default_factory=list)

    ips_sensors: list[FGIPSSensor] = Field(default_factory=list)
    profile_groups: list[FGProfileGroup] = Field(default_factory=list)

    ssl_vpn_settings: list[FGSSLVPNSettings] = Field(
        default_factory=list
    )
    ssl_vpn_realms: list[FGSSLVPNRealm] = Field(default_factory=list)
    ssl_vpn_clients: list[FGSSLVPNClient] = Field(default_factory=list)
    ssl_vpn_user_bookmarks: list[FGSSLVPNUserBookmark] = Field(default_factory=list)
    ssl_vpn_user_group_bookmarks: list[FGSSLVPNUserGroupBookmark] = Field(default_factory=list)

    ssl_vpn_portals: list[FGSSLVPNPortal] = Field(default_factory=list)
    ssl_vpn_host_check_software: list[FGSSLVPNHostCheckSoftware] = Field(default_factory=list)

    local_users: list[FGLocalUser] = Field(default_factory=list)
    user_groups: list[FGUserGroup] = Field(default_factory=list)
    fsso_groups: list[FGFSSOGroup] = Field(default_factory=list)

    service_categories: list[FGServiceCategory] = Field(default_factory=list)

    administrators: list[FGAdministrator] = Field(default_factory=list)

    admin_profiles: list[FGAdminProfile] = Field(default_factory=list)

    external_resources: list[FGExternalResource] = Field(default_factory=list)

    # System / HA / SNMP / DNS / NTP / FortiGuard
    global_settings: tuple[FGGlobalSettings, ...] = ()
    system_settings: list[FGSystemSettings] = Field(default_factory=list)
    ike_settings: list[FGIKESettings] = Field(default_factory=list)
    dns_settings: tuple[FGDNSSettings, ...] = ()
    email_alert_settings: list[FGEmailAlertSettings] = Field(default_factory=list)
    email_servers: list[FGEmailServer] = Field(default_factory=list)
    ntp_settings: tuple[FGNTPSettings, ...] = ()
    ha_settings: list[FGHASettings] = Field(default_factory=list)
    snmp_sysinfo: list[FGSNMPSysinfo] = Field(default_factory=list)
    snmp_communities: list[FGSNMPCommunity] = Field(default_factory=list)
    snmp_users: list[FGSNMPUser] = Field(default_factory=list)
    fortiguard: list[FGFortiGuard] = Field(default_factory=list)

    # Dynamic Routing & Multicast
    bgp_settings: list[FGBGPSettings] = Field(default_factory=list)
    ospf_settings: list[FGOSPFSettings] = Field(default_factory=list)
    ospf_ipv6_settings: list[FGOSPFv3Settings] = Field(default_factory=list)
    rip_settings: list[FGRIPSettings] = Field(default_factory=list)
    policy_routes: list[FGPolicyRoute] = Field(default_factory=list)
    prefix_lists: list[FGPrefixList] = Field(default_factory=list)
    route_maps: list[FGRouteMap] = Field(default_factory=list)
    as_path_lists: list[FGASPathList] = Field(default_factory=list)
    community_lists: list[FGCommunityList] = Field(default_factory=list)
    router_multicast: list[FGRouterMulticast] = Field(default_factory=list)
    ipam_settings: list[FGSystemIPAM] = Field(default_factory=list)
    netflow_settings: list[FGSystemNetflow] = Field(default_factory=list)
    virtual_switches: list[FGVirtualSwitch] = Field(default_factory=list)
    physical_switches: list[FGPhysicalSwitch] = Field(default_factory=list)
    fortiextenders: list[FGFortiExtender] = Field(default_factory=list)

    # Extended Policies & Shapers
    proxy_policies: list[FGProxyPolicy] = Field(default_factory=list)
    proxy_addresses: list[FGProxyAddress] = Field(default_factory=list)
    auth_policies: list[FGAuthPolicy] = Field(default_factory=list)
    traffic_shapers: list[FGTrafficShaper] = Field(default_factory=list)
    ldb_monitors: list[FGLDBMonitor] = Field(default_factory=list)

    # Security Profiles
    antivirus_profiles: list[FGAntivirusProfile] = Field(default_factory=list)
    antivirus_settings: list[FGAntivirusSettings] = Field(default_factory=list)
    web_filter_profiles: list[FGWebFilterProfile] = Field(default_factory=list)
    web_filter_search_engines: list[FGWebFilterSearchEngine] = Field(default_factory=list)
    icap_profiles: list[FGICAPProfile] = Field(default_factory=list)
    virtual_patch_profiles: list[FGVirtualPatchProfile] = Field(default_factory=list)
    forticlient_ems_entries: list[FGFCTEMSEntry] = Field(default_factory=list)
    ssh_settings: list[FGSSHSetting] = Field(default_factory=list)
    ssh_local_cas: list[FGSSHLocalCredential] = Field(default_factory=list)
    ssh_local_keys: list[FGSSHLocalCredential] = Field(default_factory=list)
    url_filter_tables: list[FGURLFilterTable] = Field(default_factory=list)
    dns_domain_filter_tables: list[FGDNSDomainFilterTable] = Field(default_factory=list)
    web_filter_local_categories: list[FGWebFilterLocalCategory] = Field(default_factory=list)
    web_filter_local_ratings: list[FGWebFilterLocalRating] = Field(default_factory=list)
    web_filter_overrides: list[FGWebFilterOverride] = Field(default_factory=list)
    dns_filter_profiles: list[FGDNSFilterProfile] = Field(default_factory=list)
    application_lists: list[FGApplicationList] = Field(default_factory=list)
    file_filter_profiles: list[FGFileFilterProfile] = Field(default_factory=list)
    email_filter_profiles: list[FGEmailFilterProfile] = Field(default_factory=list)
    voip_profiles: list[FGVoIPProfile] = Field(default_factory=list)
    waf_profiles: list[FGWAFProfile] = Field(default_factory=list)
    ssl_ssh_profiles: list[FGSSLSSHProfile] = Field(default_factory=list)

    # User & Auth Extensions
    ldap_servers: list[FGLDAPServer] = Field(default_factory=list)
    radius_servers: list[FGRADIUSServer] = Field(default_factory=list)
    tacacs_servers: list[FGTACACSServer] = Field(default_factory=list)
    fsso_servers: list[FGFSSOServer] = Field(default_factory=list)
    fsso_polling_entries: list[FGFSSOPollingEntry] = Field(default_factory=list)
    fortitokens: list[FGFortiToken] = Field(default_factory=list)
    user_settings: list[FGUserSettings] = Field(default_factory=list)
    password_policies: list[FGPasswordPolicy] = Field(default_factory=list)
    system_password_policies: list[FGSystemPasswordPolicy] = Field(default_factory=list)

    # WiFi, Switch & Logging
    wireless_vaps: list[FGWirelessVAP] = Field(default_factory=list)
    wireless_wtps: list[FGWirelessWTP] = Field(default_factory=list)
    wtp_profiles: list[FGWirelessWTPProfile] = Field(default_factory=list)
    wids_profiles: list[FGWirelessWIDSProfile] = Field(default_factory=list)
    managed_switches: list[FGManagedSwitch] = Field(default_factory=list)
    fortilink_settings: list[FGFortiLinkSettings] = Field(default_factory=list)
    syslog_settings: list[FGSyslogSettings] = Field(default_factory=list)
    log_memory_settings: list[FGLogMemorySettings] = Field(default_factory=list)
    log_disk_settings: list[FGLogDiskSettings] = Field(default_factory=list)
    log_settings: list[FGLogSettings] = Field(default_factory=list)
    log_threat_weights: list[FGLogThreatWeight] = Field(default_factory=list)
    guest_users: list[FGGuestUser] = Field(default_factory=list)
    switch_port_policies: list[FGSwitchPortPolicy] = Field(default_factory=list)
    switch_8021x_policies: list[FGSwitch8021XPolicy] = Field(default_factory=list)
    switch_local_access_policies: list[FGSwitchLocalAccessPolicy] = Field(default_factory=list)
    switch_lldp_profiles: list[FGSwitchLLDPProfile] = Field(default_factory=list)
    switch_qos_policies: list[FGSwitchQoSPolicy] = Field(default_factory=list)
    switch_vlan_policies: list[FGSwitchVLANPolicy] = Field(default_factory=list)
    certificates: list[FGCertificate] = Field(default_factory=list)
    local_in_policies: list[FGLocalInPolicy] = Field(default_factory=list)
    fortianalyzer_settings: list[FGFortiAnalyzerSettings] = Field(default_factory=list)
    log_fortiguard_settings: list[FGLogFortiGuardSettings] = Field(default_factory=list)
    system_storage_entries: list[FGSystemStorage] = Field(default_factory=list)
    saml_servers: list[FGSAMLServer] = Field(default_factory=list)
