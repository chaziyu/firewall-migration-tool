import {
  asRecord,
  asRows,
  cellSummary,
  isMonoColumn,
  hasReportedValue,
  interfaceRowAccent,
  isInterfaceSection,
  safeValue,
  sensitiveKey,
  type ReportRow,
} from '../reportFormatting.ts'
import { CORE_COLUMNS } from '../schemas/coreColumns.ts'
import { JUNIPER_COLUMNS, JUNIPER_DETAILS } from '../schemas/juniper.ts'
import { hasDistinctValues, isPolicyDefaultSection, isPolicySection, policyColumnOrder, policyDefaultColumns } from '../schemas/policyColumns.ts'
import { writeCsvRows } from '../reportCsv.ts'
import { identityDefaultColumns, identityFieldLabels } from '../identity/columns.ts'
import {
  CHECKPOINT_COLUMNS,
  CISCO_FTD_COLUMNS,
  FORTIGATE_COLUMNS,
  PANOS_COLUMNS,
  POLICY_TABLE_LABELS,
  SECTION_TABLE_LABELS,
  SECTION_FIELD_LABELS,
  TABLE_COLUMN_LABELS,
  VENDOR_POLICY_TABLE_LABELS,
} from '../schemas/columns.ts'
import {
  FORTIGATE_DETAILS,
  IDENTITY_DETAILS,
  PANOS_DETAILS,
} from '../schemas/details.ts'

export function reportCounts(data: { summary?: ReportRow; sections?: ReportRow }) {
  const summary = asRecord(data.summary)
  const objects = asRecord(summary.objects)
  const sections = asRecord(data.sections)
  const count = (keys: string[]) => {
    for (const key of keys) {
      const value = objects[key] ?? summary[key]
      if (typeof value === 'number') return value
    }
    return null
  }
  const objectKeys = ['addresses', 'address_groups', 'services', 'service_groups']
  const configured = objectKeys.map((key) => count([key]))
  const severity = asRecord(asRecord(summary.validation).severity_counts)
  const findings = asRows(sections.validation)
  return {
    policies: count(['policies', 'security_rules', 'access_control_policies']),
    objects: configured.every((value) => value !== null) ? configured.reduce<number>((sum, value) => sum + value!, 0) : null,
    interfaces: count(['interfaces']),
    errors: typeof severity.error === 'number' ? severity.error : findings.filter((row) => String(row.severity).toLowerCase() === 'error').length,
    warnings: typeof severity.warning === 'number' ? severity.warning : findings.filter((row) => String(row.severity).toLowerCase() === 'warning').length,
  }
}

const ACRONYMS: Record<string, string> = {
  acl: 'ACL', acls: 'ACLs', acp: 'ACP', api: 'API', arp: 'ARP', ca: 'CA', cas: 'CAs',
  cli: 'CLI', cve: 'CVE', dhcp: 'DHCP', dns: 'DNS', dos: 'DoS', dtls: 'DTLS',
  fdm: 'FDM', fmc: 'FMC', fqdn: 'FQDN', fqdns: 'FQDNs', ftd: 'FTD',
  ha: 'HA', http: 'HTTP', https: 'HTTPS', icmp: 'ICMP', id: 'ID', ids: 'IDs',
  ike: 'IKE', ikev2: 'IKEv2', ip: 'IP', ips: 'IPS', ipsec: 'IPsec', ipv4: 'IPv4', ipv6: 'IPv6',
  ldap: 'LDAP', lina: 'LINA', mac: 'MAC', mtu: 'MTU', nat: 'NAT', pat: 'PAT',
  pki: 'PKI', qos: 'QoS', radius: 'RADIUS', ra: 'RA', sgt: 'SGT', sla: 'SLA', snmp: 'SNMP',
  ssh: 'SSH', ssl: 'SSL', tcp: 'TCP', tls: 'TLS', udp: 'UDP', url: 'URL', urls: 'URLs',
  uuid: 'UUID', uuids: 'UUIDs', vdom: 'VDOM', vlan: 'VLAN', vlans: 'VLANs', vpn: 'VPN', vrf: 'VRF',
  snat: 'SNAT', dnat: 'DNAT', ntp: 'NTP', bgp: 'BGP', ebgp: 'eBGP', ibgp: 'iBGP',
  as: 'AS', asn: 'ASN', ospf: 'OSPF', ospfv3: 'OSPFv3', ospf6: 'OSPFv3', ecmp: 'ECMP',
  bfd: 'BFD', rip: 'RIP', mpls: 'MPLS', pbf: 'PBF', vrrp: 'VRRP', wan: 'WAN',
  lan: 'LAN', dmz: 'DMZ', ndp: 'NDP', gre: 'GRE', igmp: 'IGMP', pim: 'PIM',
  mss: 'MSS', lacp: 'LACP', lldp: 'LLDP', stp: 'STP', rstp: 'RSTP', mstp: 'MSTP',
  mclag: 'MCLAG', icl: 'ICL', poe: 'PoE', ikev1: 'IKEv1', pfs: 'PFS', psk: 'PSK',
  dpd: 'DPD', esp: 'ESP', vti: 'VTI', isakmp: 'ISAKMP', aaa: 'AAA', sso: 'SSO',
  saml: 'SAML', eap: 'EAP', tacacs: 'TACACS+', tacplus: 'TACACS+', nac: 'NAC', mab: 'MAB',
  utm: 'UTM', dlp: 'DLP', waf: 'WAF', casb: 'CASB', hip: 'HIP', crl: 'CRL',
  ocsp: 'OCSP', fips: 'FIPS', ssid: 'SSID', rssi: 'RSSI', wpa: 'WPA', wpa2: 'WPA2',
  wpa3: 'WPA3', gui: 'GUI', cpu: 'CPU', oid: 'OID', uid: 'UID', uids: 'UIDs',
  sdwan: 'SD-WAN', netflow: 'NetFlow', fortilink: 'FortiLink', fortiguard: 'FortiGuard', fortianalyzer: 'FortiAnalyzer', fortimanager: 'FortiManager',
  forticloud: 'FortiCloud', fortiap: 'FortiAP', fortiswitch: 'FortiSwitch', fortios: 'FortiOS', globalprotect: 'GlobalProtect', wildfire: 'WildFire',
  panos: 'PAN-OS', vsys: 'VSYS', asdm: 'ASDM', mpf: 'MPF', asa: 'ASA', vip: 'VIP',
  vips: 'VIPs', pppoe: 'PPPoE', sip: 'SIP', rtp: 'RTP', syn: 'SYN', av: 'AV',
  sdn: 'SDN', fsso: 'FSSO', mfa: 'MFA', idp: 'IdP', sp: 'SP', wids: 'WIDS',
  icap: 'ICAP', ipam: 'IPAM', scep: 'SCEP', ddns: 'DDNS', ddos: 'DDoS', tftp: 'TFTP',
  ftp: 'FTP', sftp: 'SFTP', smtp: 'SMTP', imap: 'IMAP', pop3: 'POP3', spi: 'SPI',
  ah: 'AH', l2tp: 'L2TP', pptp: 'PPTP', wccp: 'WCCP', pap: 'PAP', chap: 'CHAP',
  mschap: 'MS-CHAP', voip: 'VoIP', dh: 'DH', vci: 'VCI', ems: 'EMS', snort: 'Snort',
  gaia: 'Gaia', smartconsole: 'SmartConsole', junos: 'Junos',
}

// Shared semantic labels. Keep original keys and values untouched.
const FIELD_LABELS: Record<string, string> = {
    host_inbound_origin: 'Host-inbound source', management_access: 'Management access',
    srcaddr: 'Source address', dstaddr: 'Destination address',
    srcintf: 'Source interface', dstintf: 'Destination interface',
    nexthop: 'Next Hop', nexthop_type: 'Next Hop Type',
    bgp_as: 'BGP AS', snat_route_change: 'SNAT Route Change',
    srcaddr_resolution: 'Source Address Resolution', dstaddr_resolution: 'Destination Address Resolution',
    av_profile: 'Antivirus Profile', authen_type: 'Authentication Type', sso_auth_method: 'SSO Authentication Method',
    psk_present: 'Pre-shared Key Configured', psk_configured: 'Pre-shared Key Configured',
    ikev1_psk_present: 'IKEv1 Pre-shared Key Configured', ikev2_hex_psk_only: 'IKEv2 Hexadecimal PSK Only',
    timeout_sip: 'SIP Timeout', timeout_sip_media: 'SIP Media Timeout',
    logtraffic: 'Traffic Logging', logstart: 'Log at Session Start',

  ntpsync: 'NTP Synchronization',
  ntpservers: 'NTP Servers', ntpserver: 'NTP Servers', ntp_servers: 'NTP Servers',
  syncinterval: 'Synchronization interval',
  admintimeout: 'Admin idle timeout', admin_port: 'Admin HTTP port', admin_sport: 'Admin HTTPS port',
  admin_ssh_port: 'Admin SSH port', admin_telnet_port: 'Admin Telnet port',
  management_port_use_admin_sport: 'Management port uses admin HTTPS port',
  admin_https_redirect: 'HTTPS redirect', gui_https_redirect: 'GUI HTTPS redirect',
  admin_server_cert: 'Admin server certificate', admin_lockout_duration: 'Admin lockout duration',
  admin_lockout_threshold: 'Admin lockout threshold', gui_date_time_source: 'GUI date/time source',
  gui_auto_upgrade_setup_warning: 'GUI auto-upgrade setup warning', gui_device_latitude: 'GUI device latitude',
  gui_device_longitude: 'GUI device longitude', gui_ipv6: 'GUI IPv6', proxy_auth_timeout: 'Proxy authentication timeout',
  proxy_inline_ips: 'Proxy-mode inline IPS', ha_session_pickup: 'HA session pickup preference',
  ips_packet_quota: 'Packet log disk quota', packet_log_history: 'Packet log history',
  packet_log_memory: 'Packet log memory', packet_log_post_attack: 'Post-attack packet capture',
  sip_nat_trace: 'SIP NAT trace', h323_direct_model: 'H.323 direct model',
  hbdev: 'Heartbeat interfaces', password_configured: 'Password configured',
  expire_status: 'Password expiration', expire_day: 'Expiration period',
  expire_days: 'Expiration period', reuse_password: 'Password reuse',
  dns_database: 'DNS database', load_balance: 'Load balancing', dos_policy: 'DoS policy',
  explicit_proxy: 'Explicit proxy', dynamic_routing: 'Dynamic routing',
  policy_based_ipsec: 'Policy-based IPsec', ips: 'IPS', waf_profile: 'WAF profile',
  allow_unnamed_policy: 'Unnamed policy', multiple_interface_policy: 'Multiple interface policy',
    checkpoint_vpn_inspector: 'VPN community inspector', vpn_communities: 'VPN communities', vpn_domains: 'VPN domains', vtis: 'Virtual tunnel interfaces',
    threat_profiles: 'Threat Prevention profiles', threat_rules: 'Threat Prevention rules',
    threat_exceptions: 'Threat Prevention exceptions', collection_coverage: 'Collection coverage',
    https_inspection_rules: 'HTTPS Inspection rules', implied_rules: 'Implied rules', mobile_access_rules: 'Mobile Access rules',
    backup_ordering: 'Backup ordering', backup_position: 'Stored position', position_code: 'Stored position code',
    site_categories: 'Site categories', policy_kind: 'Policy kind', mobile_profile: 'Mobile profile',
    management_users: 'Management users', management_administrators: 'Management administrators',
    physical_switches: 'Physical Switches', virtual_switches: 'Virtual Switches', system_ike: 'IKE Settings',
    webfilter_search_engines: 'Web Filter Search Engines', icap_profiles: 'ICAP Profiles', virtual_patch_profiles: 'Virtual Patch Profiles',
    fctems: 'FortiClient EMS', ssh_settings: 'SSH Settings', ssh_local_cas: 'SSH Local CAs', ssh_local_keys: 'SSH Local Keys',
    dhcp6_servers: 'DHCPv6 Servers', remote_group_matches: 'Remote Group Matches', sdn_proxies: 'SDN Proxies',
    fortiextenders: 'FortiExtender', on_demand_sniffers: 'On-demand Sniffers', affinity_interrupts: 'CPU Interrupt Affinity', serial_ports: 'Serial Ports',
    rule_count: 'Rules', policy_references: 'Policy References', rule_references: 'Rule References',
    category_rules: 'Category Rules', rule_entries: 'Rule Entries', assigned_profiles: 'Assigned Profiles',
    urlfilter_table: 'URL Filter', domain_filter_table: 'Domain Filter',
    dns_protection: 'DNS Protection', sip_status: 'SIP Status', sip_rtp: 'SIP RTP',
    safe_search_enforcement: 'Safe Search', scan_botnet_connections: 'Botnet Scanning',
    policy_id: 'Policy ID', rule_id: 'Rule ID', route_id: 'Route ID', sdwan: 'SD-WAN',
    domain_id: 'Domain ID', device_id: 'Device ID', device_name: 'Device', virtual_router_name: 'Virtual Router',
    parent_policy_name: 'Parent Policy', vdom: 'VDOM', ip: 'IP / prefix', nat: 'NAT',
    ike_version: 'IKE version', vpn_inspector: 'Site-to-Site Inspector', vpn_tunnels: 'VPN tunnels', vpn_phase2: 'VPN phase 2', ssl_to_ipsec: 'SSL-to-IPsec Assistant',
    tunnel_interface: 'Tunnel interface', virtual_router: 'Virtual router', phase2_count: 'Phase 2', route_count: 'Routes', policy_count: 'Policies', finding_count: 'Checks',
    ssl_vpn_settings: 'SSL VPN settings', ssl_vpn_bookmarks: 'SSL VPN bookmarks', status: 'Reported status', review: 'Review',
    reqclientcert: 'Client certificate required', ssl_min_proto_ver: 'Minimum TLS version', ssl_max_proto_ver: 'Maximum TLS version',
    reported_listener_port: 'Listening port', reported_listener_interfaces: 'Listening interfaces', reported_certificate: 'Server certificate (reported)', reported_default_portal: 'Default portal (reported)',
    resolved_ip_pools: 'Resolved IPv4 client pools', resolved_ipv6_pools: 'Resolved IPv6 client pools', split_tunneling_effective: 'Effective split tunneling', split_route_mode: 'Split routing mode',
    direct_ssl_policy_count: 'SSL ingress policy count', direct_ssl_policy_ids: 'SSL ingress policy IDs',
    vips: 'Virtual IPs', vip_groups: 'VIP groups', ip_pools: 'IP pools', wildcard_fqdns: 'Wildcard FQDNs',
    dhcp_servers: 'DHCP servers', ssl_vpn_portals: 'SSL VPN portals',
    extip: 'External IP', extintf: 'External interface', mappedip: 'Mapped IPs',
    extport: 'External port', mappedport: 'Mapped port', startip: 'Start IP', endip: 'End IP',
    arp_reply: 'ARP reply', accprofile: 'Admin profile', trusthosts: 'Trusted hosts', vdoms: 'Allowed VDOMs',
    address_kind: 'Address type', normalized_value: 'Normalized value', source_type: 'Source type',
    ipv4_value: 'IPv4 definition', ipv6_value: 'IPv6 definition', address_family: 'Address family',
    ipv4_mask_length: 'IPv4 mask length', ipv4_range_end: 'IPv4 range end', ipv6_mask_length: 'IPv6 mask length',
    rule_order: 'Rule position', source_order: 'Source inventory order', rule_uuid: 'Rule UUID',
    effective_action: 'Action', effective_status: 'Status', nat_mode: 'NAT mode', nat_applicability: 'NAT applicability',
    vip_reference_status: 'Policy references', vip_policy_ids: 'Referencing policy IDs',
    kind: 'Interface type', vlanid: 'VLAN ID', allowaccess: 'Management access',
    interface_management_access: 'Management access', management_access_protocols: 'Profile protocols',
    management_permitted_ips: 'Permitted source IPs', management_profile_resolution: 'Management profile resolution',
    parent: 'Parent interface', hierarchy_parent: 'Hierarchy parent', relationship_type: 'Relationship type',
    aggregate: 'Aggregate', members: 'Members', topology_path: 'Topology path', fortilink_role: 'FortiLink role',
    topology_identity: 'Topology identity', trunk_members: 'Trunk members', trunk_member_of: 'Trunk member of',
    vlan_relationships: 'VLAN relationships', mclag_peer_ids: 'Configured MCLAG peers', relationship_issues: 'Relationship findings',
    source_id: 'Source identity', target_id: 'Target identity', configured_name: 'Configured reference',
    resolution: 'Resolution', evidence: 'Evidence', operational_status: 'Operational status',
    target_vlan_id: 'Target VLAN ID', fortilink_interface: 'FortiLink interface',
    secondary_ips: 'Secondary IPs', vrf: 'VRF', issues: 'Topology issues',
    physical_interfaces: 'Underlying ports', mtu: 'MTU', tcp_mss: 'TCP MSS',
    ha_priority: 'HA priority', snmp_index: 'SNMP index', defaultgw: 'Default gateway',
    lacp_mode: 'LACP mode', lacp_speed: 'LACP speed', management_ip: 'Management IP', dhcp_relay_ip: 'DHCP relay IP',
    system_global: 'System global', system_dns: 'System DNS', system_ntp: 'NTP Settings',
    ha_config: 'HA configuration', snmp_sysinfo: 'SNMP sysinfo', snmp_communities: 'SNMP communities', snmp_users: 'SNMP users',
    fortiguard: 'FortiGuard', router_bgp: 'BGP router', router_ospf: 'OSPF router', router_ospf6: 'OSPFv3 router', router_rip: 'RIP router',
    policy_routes: 'Policy routes', prefix_lists: 'Prefix lists', route_maps: 'Route maps', aspath_lists: 'AS-path lists',
    community_lists: 'Community lists', router_multicast: 'Multicast router', multicast_addresses: 'Multicast addresses', multicast_policies: 'Multicast policies', system_ipam: 'System IPAM',
    proxy_policies: 'Proxy policies', auth_policies: 'Authentication policies', traffic_shapers: 'Traffic shapers', ldb_monitors: 'Load balance monitors',
    virtual_servers: 'Virtual servers', antivirus_profiles: 'Antivirus profiles', webfilter_profiles: 'Web filter profiles',
    urlfilter_tables: 'URL filter tables', dnsfilter_profiles: 'DNS filter profiles', dns_domain_filter_tables: 'DNS domain filter tables', application_lists: 'Application lists',
    file_filter_profiles: 'File filter profiles', emailfilter_profiles: 'Email filter profiles', voip_profiles: 'VoIP profiles',
    waf_profiles: 'WAF profiles', ssl_ssh_profiles: 'SSL/SSH inspection', dlp_profiles: 'DLP profiles', dlp_dependencies: 'DLP dependencies',
    automation_stitches: 'Automation stitches', automation_triggers: 'Automation triggers', automation_actions: 'Automation actions', ldap_servers: 'LDAP servers', radius_servers: 'RADIUS servers',
    tacacs_servers: 'TACACS+ servers', fsso_servers: 'FSSO servers', fsso_groups: 'FSSO Groups', fsso_pollings: 'FSSO polling', fortitokens: 'FortiTokens',
    wireless_vaps: 'SSIDs', wireless_wtps: 'Managed FortiAPs', wtp_profiles: 'FortiAP Profiles', wids_profiles: 'WIDS Profiles',
    managed_switches: 'Managed FortiSwitches', switch_port_policies: 'Port Policies', nac_policies: 'NAC Policies',
    wtp_id: 'Access Point', wtp_profile: 'Profile', ap_scan: 'Rogue AP Detection',
    local_bridging: 'Local Bridging', firmware_provision_version: 'Firmware Version',
    guest_vlan: 'Guest VLAN', guest_auth_delay: 'Guest Auth Delay',
    mac_auth_bypass: 'MAC Auth Bypass', eap_passthru: 'EAP Pass Through',
    radius_timeout_overwrite: 'Override RADIUS', assign_vlan: 'Assign VLAN',
    matched_devices: 'Matched Devices', hw_vendor: 'HW Vendor',
    syslog_settings: 'Syslog settings', log_settings: 'Log settings',
    fortianalyzer_settings: 'FortiAnalyzer settings', log_fortiguard_settings: 'FortiCloud log settings',
    log_threat_weights: 'Threat weight settings', system_password_policies: 'System password policy',
    system_storages: 'System storage', local_in_policies: 'Local-in policies',
    saml_servers: 'SAML servers', dedicated_to: 'Dedicated to', ipv6_address: 'IPv6 address',
    device_setup_settings: 'Device setup', ha_configs: 'HA configuration',
    qos_rules: 'QoS policies', pbf_rules: 'PBF rules', decryption_rules: 'Decryption policies',
    tunnel_inspect_rules: 'Tunnel inspection', app_override_rules: 'Application override', authentication_rules: 'Authentication policies', dos_rules: 'DoS policies',
    dynamic_user_groups: 'Dynamic user groups', external_lists: 'External dynamic lists', custom_url_categories: 'Custom URL categories',
    anti_spyware_profiles: 'Anti-Spyware profiles', url_filtering_profiles: 'URL Filtering profiles', file_blocking_profiles: 'File Blocking profiles',
    wildfire_profiles: 'WildFire profiles', data_filtering_profiles: 'Data Filtering profiles', dos_protection_profiles: 'DoS Protection profiles',
    decryption_profiles: 'Decryption profiles', log_forwarding_profiles: 'Log Forwarding profiles',
    virtual_wires: 'Virtual wires', gre_tunnels: 'GRE tunnels', dns_proxies: 'DNS proxies',
    zone_protection_profiles: 'Zone Protection profiles', lldp_profiles: 'LLDP profiles', bfd_profiles: 'BFD profiles',
    ssl_tls_service_profiles: 'SSL/TLS service profiles', radius_server_profiles: 'RADIUS server profiles', ldap_server_profiles: 'LDAP server profiles',
    tacplus_server_profiles: 'TACACS+ server profiles', syslog_server_profiles: 'Syslog server profiles',
    email_server_profiles: 'Email server profiles', snmptrap_server_profiles: 'SNMP trap profiles', http_server_profiles: 'HTTP server profiles',
    extraction_coverage: 'Extraction coverage', source_inventory: 'Source inventory'
}

function contextualFieldLabel(key: string, subsection: string, vendor: string): string | undefined {
  if (vendor === 'palo_alto' && ['applications', 'custom_applications'].includes(subsection) && key === 'protocol_port') return 'Protocol / Port'
  return SECTION_FIELD_LABELS[`${vendor}:${subsection}`]?.[key]
    ?? SECTION_FIELD_LABELS[`${vendor}:*`]?.[key]
    ?? SECTION_FIELD_LABELS[subsection]?.[key]
}

export function fieldLabel(key: string, subsection = '', vendor = ''): string {
  const normalized = key.toLowerCase().replace(/[\s-]+/g, '_')
  return contextualFieldLabel(normalized, subsection, vendor)
    ?? identityFieldLabels[normalized] ?? FIELD_LABELS[normalized]
    ?? key.replace(/[_-]/g, ' ').replace(/\b\w+\b/g, word => ACRONYMS[word.toLowerCase()] ?? word.charAt(0).toUpperCase() + word.slice(1))
}

export function tableColumnLabel(key: string, subsection = '', vendor = ''): string {
  if (key === 'extraction_status' || ['extraction_coverage', 'source_inventory'].includes(subsection) && key === 'status') return 'Extraction Status'
  if (isPolicyDefaultSection(subsection, vendor)) {
    const vendorLabel = VENDOR_POLICY_TABLE_LABELS[vendor]?.[key]
    if (vendorLabel) return vendorLabel
  }
  const sectionLabel = SECTION_TABLE_LABELS[`${vendor}:${subsection}`]?.[key] ?? SECTION_TABLE_LABELS[subsection]?.[key]
  if (sectionLabel) return sectionLabel
  const contextual = contextualFieldLabel(key.toLowerCase().replace(/[\s-]+/g, '_'), subsection, vendor)
  return contextual ?? (isPolicySection(subsection) ? POLICY_TABLE_LABELS[key] : undefined) ?? TABLE_COLUMN_LABELS[key] ?? fieldLabel(key, subsection, vendor)
}

const ID_WIDTH_KEYS = new Set([
  'policy_id', 'rule_id', 'route_id', 'id', 'seq_num', 'position', 'sequence',
  'rule_order', 'source_order', 'distance', 'priority', 'mtu', 'vlanid', 'tag',
  'port', 'extport', 'mappedport', 'source_port', 'start_line_number', 'end_line_number',
  'phase2_count', 'route_count', 'policy_count', 'finding_count', 'source_records', 'typed_objects',
])

const BADGE_FLAG_WIDTH_KEYS = new Set([
  'action', 'effective_action', 'status', 'effective_status', 'effective_state', 'enabled', 'disabled', 'inactive', 'vdom', 'scope', 'pfs', 'nat', 'role', 'kind', 'type',
  'protocol', 'logtraffic', 'schedule', 'admin', 'arp_reply', 'mode', 'address_family',
  'ike_version', 'extraction_status', 'health',
])

const INTERFACE_ZONE_WIDTH_KEYS = new Set([
  'source_interfaces', 'destination_interfaces', 'srcintf', 'dstintf', 'from_zones', 'to_zones', 'source_zones', 'destination_zones',
  'interface', 'extintf', 'device', 'input_device', 'output_device', 'associated_interface',
  'parent', 'zone', 'zones',
])

const IDENTITY_WIDTH_KEYS = new Set([
  'name', 'policy_name', 'display_name', 'hostname', 'ssid', 'wtp_id', 'switch_id',
])

const LONG_TEXT_WIDTH_KEYS = new Set([
  'comment', 'comments', 'description', 'values', 'source_path',
])

const BADGE_POTENTIAL_KEYS = new Set([
  'action', 'status', 'disabled', 'kind', 'type', 'role', 'extraction_status',
  'admin', 'ap_scan', 'mac_auth_bypass', 'eap_passthru', 'radius_timeout_overwrite',
])

const POLICY_WIDTH_BOUNDS: Record<string, [number, number]> = {
  rule_order: [60, 88], policy_id: [72, 112], name: [100, 220],
  source_interfaces: [90, 140], destination_interfaces: [90, 140],
  source_addresses: [120, 220], destination_addresses: [120, 220], services: [100, 175],
  from_zones: [90, 140], to_zones: [90, 140], application: [100, 175], service: [100, 175],
  disabled: [90, 108], source_translation_display: [150, 240], destination_translation_display: [150, 240],
  action: [90, 108], effective_action: [90, 108], nat: [70, 90],
  status: [90, 108], effective_status: [90, 108], match_conditions: [150, 240],
}

function columnWidthBounds(key: string, policy = false): [number, number] {
  const normalized = key.toLowerCase()
  if (policy && POLICY_WIDTH_BOUNDS[normalized]) return POLICY_WIDTH_BOUNDS[normalized]
  if (ID_WIDTH_KEYS.has(normalized)) return [40, 88]
  if (BADGE_FLAG_WIDTH_KEYS.has(normalized) || normalized.endsWith('_configured')) return [54, 108]
  if (INTERFACE_ZONE_WIDTH_KEYS.has(normalized)) return [64, 140]
  if (IDENTITY_WIDTH_KEYS.has(normalized)) return [60, 175]
  if (LONG_TEXT_WIDTH_KEYS.has(normalized)) return [84, 210]
  return [60, 185]
}

/**
 * Estimates a column's pixel width from sampled cell values and its 2-line header label,
 * clamped to semantic per-column bounds so sparse/short columns don't force horizontal scroll.
 */
export function estimateColumnWidthPx(
  key: string,
  rows: ReportRow[],
  options?: { label?: string; getValue?: (row: ReportRow) => unknown; flatStatus?: boolean; policy?: boolean },
): number {
  const [minPx, maxPx] = columnWidthBounds(key, options?.policy)
  const sampleLimit = Math.min(rows.length, 200)
  const lengths: number[] = []
  const getValue = options?.getValue
  for (let i = 0; i < sampleLimit; i += 1) {
    const row = rows[i]
    const rawText = cellSummary(getValue ? getValue(row) : row[key])
    lengths.push(rawText === '—' ? 0 : rawText.length)
  }

  let charLen = 0
  if (lengths.length > 0) {
    lengths.sort((a, b) => a - b)
    const p90Index = Math.min(lengths.length - 1, Math.floor((lengths.length - 1) * 0.9))
    charLen = lengths[p90Index]
  }

  const charWidth = isMonoColumn(key) ? 6.6 : 6.2
  const badgePad = !options?.flatStatus && BADGE_POTENTIAL_KEYS.has(key.toLowerCase()) ? 12 : 0
  const contentPx = charLen * charWidth + 14 + badgePad

  const label = options?.label ?? tableColumnLabel(key)
  const words = label.trim().split(/\s+/).filter(Boolean)
  const maxWordLen = words.length ? Math.max(...words.map((w) => w.length)) : 0
  const halfLen = Math.ceil(label.length / 2)
  const headerPx = Math.max(maxWordLen, halfLen) * 6.4 + 14

  return Math.round(Math.min(maxPx, Math.max(minPx, contentPx, headerPx)))
}

export function sectionLegend(subsection: string, rows: ReportRow[]): Array<{ label: string; variant: string }> {
  if (!rows.length) return []
  const sub = subsection.toLowerCase()
  if (isInterfaceSection(sub)) {
    const accents = new Set(rows.map(interfaceRowAccent))
    const items: Array<{ label: string; variant: string }> = []
    if (accents.has('aggregate')) items.push({ label: 'Aggregate / Switch', variant: 'info' })
    if (accents.has('vlan')) items.push({ label: 'VLAN / Sub-interface', variant: 'purple' })
    if (accents.has('issue')) items.push({ label: 'Issue', variant: 'warn' })
    return items
  }
  return []
}

// Only identity/core fields may be offered without a reported value.
const REQUIRED_COLUMNS = new Set(['name', 'id', 'policy_id', 'rule_id', 'route_id', 'type', 'kind',
  'action', 'effective_action', 'enabled', 'disabled', 'status', 'effective_status',
  'resolution_status', 'extraction_status', 'position', 'rule_order', 'source_addresses',
  'destination_addresses', 'source_interfaces', 'destination_interfaces', 'services', 'members'])
const FMC_POLICY_DETAILS = new Set(['rule_id', 'policy_id', 'native_rule_id', 'collection_order', 'source_plane',
  'source_context', 'scope_details', 'domain_id', 'device_id', 'virtual_router_id', 'virtual_router_name',
  'parent_policy_id', 'parent_policy_name', 'acl_evidence', 'default_settings', 'default_action', 'additional_settings'])

const PAN_POLICY_DETAILS = new Set(['source_identity', 'source_path', 'source_order', 'rule_uuid', 'object_id', 'explicit_fields', 'additional_settings', 'raw_extra', 'schema_version'])

const FORTIGATE_POLICY_DETAILS = new Set(['object_id', 'action_origin', 'status_origin',
  'explicit_fields', 'additional_settings', 'internet_service_catalog'])

type ColumnAlias = readonly [raw: string, preferred: string, canonical?: boolean]
const EFFECTIVE_POLICY_ALIASES: readonly ColumnAlias[] = [
  ['action', 'effective_action', true],
  ['status', 'effective_status', true],
]
const FORTIGATE_NAT_RENAMED_ALIASES: readonly ColumnAlias[] = [
  ['translation_type', 'snat_type_display'],
  ['pool_names', 'snat_pool_display'],
  ['translated_addresses', 'snat_address_display'],
]
const PANOS_NAT_DISPLAY_ALIASES: readonly ColumnAlias[] = [
  ['source_translation', 'source_translation_display'],
  ['destination_translation', 'destination_translation_display'],
  ['dynamic_destination_translation', 'destination_translation_display'],
]
function columnAliases(subsection: string, vendor: string): ColumnAlias[] {
  if (isPolicyDefaultSection(subsection, vendor)) {
    if (vendor === 'fortigate') return [...EFFECTIVE_POLICY_ALIASES, ['source_name', 'name']]
    if (vendor === 'palo_alto') return [['source_interfaces', 'from_zones'], ['destination_interfaces', 'to_zones'], ['source', 'source_addresses'], ['destination', 'destination_addresses'], ['service', 'services']]
    if (vendor === 'cisco_asa') return [['acl_name', 'name']]
    if (vendor === 'checkpoint') return [['domain', 'scope']]
  }
  if (vendor === 'palo_alto' && subsection === 'nat') return [['source', 'source_addresses'], ['destination', 'destination_addresses'], ['policy_name', 'name']]
  return []
}

const POLICY_TECHNICAL_FIELDS = new Set(['object_id', 'provenance', 'rule_uid', 'package_uid', 'layer_uid', 'parent_rule_uid'])

export function rowColumns(rows: ReportRow[], subsection = '', vendor = '') {
  const policy = isPolicyDefaultSection(subsection, vendor)
  const required = new Set([...REQUIRED_COLUMNS, ...(policy ? policyColumnOrder(vendor) : CORE_COLUMNS[vendor]?.[subsection] ?? []),
    ...(subsection === 'interface_topology' ? INTERFACE_DEFAULT_COLUMNS : [])])
  const fmcPolicy = vendor === 'cisco_ftd' && subsection === 'policies'
  const fortigatePolicy = vendor === 'fortigate' && policy
  const panPolicy = vendor === 'palo_alto' && policy
  const panNat = vendor === 'palo_alto' && subsection === 'nat'
  const panHasPositions = (panPolicy || panNat) && rows.every(row => !hasReportedValue(row.source_order) || hasReportedValue(row.rule_order))
  if (panNat) for (const key of ['source_translation', 'destination_translation', 'dynamic_destination_translation']) required.delete(key)
  const redundant = new Set<string>()
  for (const [raw, preferred, canonical] of columnAliases(subsection, vendor)) {
    if (rows.some(row => hasReportedValue(row[preferred])) &&
        rows.every(row => !hasReportedValue(row[raw]) ||
          (hasReportedValue(row[preferred]) && (canonical || JSON.stringify(row[raw]) === JSON.stringify(row[preferred]))))) redundant.add(raw)
  }
  const hasPosition = fmcPolicy && rows.some(row => hasReportedValue(row.position))
  const hasCollectionOrder = fmcPolicy && rows.some(row => hasReportedValue(row.collection_order))
  const seen = new Set<string>()
  for (const row of rows) {
    for (const key of Object.keys(row)) {
      if (
        seen.has(key)
        || redundant.has(key)
        || (policy && ['juniper_srx', 'cisco_asa', 'checkpoint'].includes(vendor) && POLICY_TECHNICAL_FIELDS.has(key))
        || (fortigatePolicy && FORTIGATE_POLICY_DETAILS.has(key))
        || ((panPolicy || panNat) && PAN_POLICY_DETAILS.has(key) && (key !== 'source_order' || panHasPositions))
        || (fmcPolicy && FMC_POLICY_DETAILS.has(key) && !(key === 'collection_order' && !hasPosition && hasCollectionOrder) && !(key === 'rule_id' && !hasPosition && !hasCollectionOrder))
        || (vendor === 'cisco_ftd' && subsection === 'vpn_tunnels' && key === 'endpoint_details')
        || (!required.has(key) && !hasReportedValue(row[key]))
        || key === 'summary_fields' || key === 'profile_dependencies' || key === 'referencing_policies' || key === 'referencing_profile_groups'
        || key === 'identity_dependencies' || key === 'identity_consumers' || key === 'identity_reference_coverage'
        || (key === 'object_id' && typeof row.object_id === 'string' && row.object_id.startsWith('identity-'))
        || key === 'Source section'
        || key === 'review'
        || key === 'unset_fields'
        || key === 'trace_ingress'
        || (subsection === 'interface_topology' && key === 'display_name')
        || (subsection === 'interface_topology' && ['topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth'].includes(key))
        || key === 'hierarchy_parent_index'
        || ((vendor === 'palo_alto' || vendor === 'juniper_srx') && key === 'policy_id')
        || (subsection !== 'source_inventory' && (key === 'cli_vdom' || key === 'cli_scope'))
        || sensitiveKey(key, row[key])
      ) continue
      seen.add(key)
    }
  }
  const keys = [...seen]
  if (!keys.length && rows.length) return ['Source section']
  if (rows[0]?.usage_status && keys.includes('name')) return ['name', ...keys.filter(key => key !== 'name')]
  const identity = isPolicyDefaultSection(subsection, vendor)
    ? [...policyColumnOrder(vendor), 'match_conditions']
    : subsection === 'interface_topology'
    ? ['name', 'display_name', 'alias', 'description', 'vdom', 'domain_id', 'device_name', 'device_id', 'scope', 'kind', 'role', 'ip', 'vlanid', 'tag', 'zone', 'security_zone', 'sdwan_zone', 'vrf', 'status', 'allowaccess', 'issues', 'topology_issues', 'prefix', 'parent', 'members', 'aggregate', 'physical_interfaces', 'path', 'topology_path', 'topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth']
    : (vendor === 'palo_alto' && PANOS_COLUMNS[subsection])
      || (vendor === 'fortigate' && FORTIGATE_COLUMNS[subsection])
      || (vendor === 'cisco_ftd' && CISCO_FTD_COLUMNS[subsection])
      || (vendor === 'checkpoint' && CHECKPOINT_COLUMNS[subsection])
      || (vendor === 'juniper_srx' && JUNIPER_COLUMNS[subsection])
      || ['name', 'policy_id', 'rule_id', 'route_id', 'display_name', 'policy_name', 'domain_id', 'device_name', 'device_id', 'vdom', 'scope']
  return [...identity.filter(key => seen.has(key)), ...keys.filter(key => !identity.includes(key)).sort((a, b) => tableColumnLabel(a, subsection, vendor).localeCompare(tableColumnLabel(b, subsection, vendor)))]
}

const INTERFACE_DEFAULT_COLUMNS = new Set([
  'name', 'alias', 'kind', 'ip', 'vlanid', 'tag', 'zone', 'security_zone', 'status', 'allowaccess', 'vdom',
])

function shouldHideRootOnlyVdom(rows: ReportRow[]): boolean {
  if (!rows.length) return false
  let sawRoot = false
  for (const row of rows) {
    const raw = row.vdom
    if (raw == null || raw === '') continue
    if (String(raw).trim().toLowerCase() !== 'root') return false
    sawRoot = true
  }
  return sawRoot
}

function hasMultipleVdoms(rows: ReportRow[]): boolean {
  const vdoms = new Set<string>()
  for (const row of rows) {
    const raw = row.vdom
    if (raw == null || raw === '') continue
    vdoms.add(String(raw).trim().toLowerCase())
    if (vdoms.size > 1) return true
  }
  return false
}

const profileFields: Record<string, string[]> = {
  profile_groups: ['assigned_profiles'], security_profile_groups: ['assigned_profiles'],
  ips_sensors: ['comment', 'rule_entries'],
  antivirus_profiles: ['feature_set', 'configured_protocols', 'protocol_decoders'],
  webfilter_profiles: ['category_rules', 'urlfilter_table'],
  dnsfilter_profiles: ['category_rules', 'domain_filter_table'],
  application_lists: ['application_rules', 'other_application_action'],
  ssl_ssh_profiles: ['inspection_summary', 'configured_protocols'],
  dlp_profiles: ['rule_count', 'configured_actions'],
  file_filter_profiles: ['rule_count', 'configured_actions'],
  emailfilter_profiles: ['spam_filtering', 'options'],
  voip_profiles: ['sip_status', 'sip_rtp'],
  waf_profiles: ['configured_sections', 'extended_log'],
  vulnerability_profiles: ['rules', 'exceptions'],
  anti_spyware_profiles: ['rule_count', 'dns_protection'],
  url_filtering_profiles: ['category_actions', 'safe_search_enforcement'],
  wildfire_profiles: ['rule_count'], file_blocking_profiles: ['rule_count', 'configured_actions'],
  data_filtering_profiles: ['rule_count'], decryption_profiles: ['inspection_settings'],
  dos_protection_profiles: ['type'],
}

function schemaDefaultColumns(rows: ReportRow[], subsection = '', vendor = '', precomputedColumns?: string[]) {
  const available = (precomputedColumns ?? rowColumns(rows, subsection, vendor)).filter(key => key !== 'schema_version')
  if (isPolicyDefaultSection(subsection, vendor)) return policyDefaultColumns(rows, available, vendor)
  // Routing singleton defaults require reported values; intentional identity
  // and decision columns elsewhere may remain visible when unreported.
  const routingSingleton = vendor === 'fortigate' && ['router_bgp', 'router_ospf', 'router_ospf6', 'router_rip', 'router_multicast', 'router_settings'].includes(subsection)
  const columns = routingSingleton
    ? available.filter(key => rows.some(row => hasReportedValue(row[key])))
    : available
  if (routingSingleton) {
    const preferred = FORTIGATE_COLUMNS[subsection] ?? []
    const context = ['vdom', 'scope'].filter(key => columns.includes(key) && new Set(rows.map(row => row[key])).size > 1)
    const business = columns.filter(key => !['vdom', 'scope', 'explicit_fields', 'unset_fields', 'additional_settings', 'source_path', 'cli_scope', 'cli_vdom'].includes(key))
    const populatedPreferred = business.filter(key => preferred.includes(key))
    const other = business.filter(key => !populatedPreferred.includes(key))
    // Nested-only and unset-only evidence remains accessible.
    const visible = [...context, ...populatedPreferred, ...other].slice(0, 8)
    return visible.length ? visible : columns.length ? columns.slice(0, 4) : available.slice(0, 1)
  }
  if (subsection === 'extraction_coverage') return columns.filter(key => !['unknown_paths', 'semantic_unknowns'].includes(key)).slice(0, 8)
  if (vendor === 'juniper_srx' && JUNIPER_COLUMNS[subsection] && !(subsection === 'interface_topology' && columns.includes('security_zone'))) {
    return JUNIPER_COLUMNS[subsection].filter(key => columns.includes(key))
  }
  const hideRootVdom = shouldHideRootOnlyVdom(rows)
  const filterVdom = (list: string[]) => (hideRootVdom ? list.filter((key) => key !== 'vdom') : list)
  const identity = identityDefaultColumns(subsection, vendor, rows.some(row => row.identity_reference_coverage != null))
  if (identity) {
    const hasValue = (key: string) => rows.some(row => {
      const value = row[key]
      return value != null && (typeof value !== 'string' || value.trim() !== '') &&
        (typeof value !== 'object' || Object.keys(value).length > 0)
    })
    const scope = vendor === 'fortigate' ? 'vdom' : 'scope'
    const scopes = new Set(rows.map(row => row[scope] ?? ''))
    // Older reports may not contain derived directory fields; keep their source identity visible.
    const preferred = subsection === 'fsso_groups' && !hasValue('directory_group_name') ? ['name', ...identity] : identity
    const keys = scopes.size > 1 ? [...preferred, scope] : preferred
    const selected = keys.filter(key => columns.includes(key) && hasValue(key))
    return selected.length ? selected : filterVdom(columns.filter(hasValue).slice(0, 4))
  }
  if (vendor === 'cisco_ftd' && rows[0]?.details && !CISCO_FTD_COLUMNS[subsection]) {
    return ['name', 'type', 'parent_policy_name', 'policy_name', 'position', 'action', 'enabled', 'rule_count', 'realm_type', 'snort_version',
      'dns_policy', 'prefilter_policy', 'network_analysis_policy', 'identity_policy', 'details']
      .filter(key => columns.includes(key))
  }
  if (rows[0]?.usage_status && profileFields[subsection]) {
    const keys = ['name', 'vdom', 'scope', ...profileFields[subsection], 'policy_references', 'rule_references']
    return filterVdom(keys.filter(key => columns.includes(key) && (key === 'name' || rows.some(row => {
      const value = row[key]
      return value != null && (typeof value !== 'string' || value.trim()) &&
        (typeof value !== 'object' || Object.keys(value).length > 0)
    }))))
  }
  if (vendor === 'palo_alto' && ['interfaces', 'interface_topology'].includes(subsection) && columns.includes('interface_management_access')) {
    const populated = (key: string) => rows.some(row => {
      const value = row[key]
      return Array.isArray(value) ? value.length > 0 : value != null && String(value).trim() !== ''
    })
    const scopes = new Set(rows.map(row => row.scope).filter(value => value != null && value !== ''))
    const vlanKey = columns.includes('tag') ? 'tag' : 'vlanid'
    const zoneKey = columns.includes('zone') ? 'zone' : 'security_zone'
    const selected = ['name', 'kind', 'ip', ...(populated(vlanKey) ? [vlanKey] : []),
      zoneKey, ...(populated('virtual_routers') ? ['virtual_routers'] : []), 'interface_management_access']
    if (scopes.size > 1) selected.splice(1, 0, 'scope')
    return selected.filter(key => columns.includes(key))
  }
  if (vendor === 'checkpoint' && subsection === 'interface_topology' && !columns.includes('security_zone')) {
    return CHECKPOINT_COLUMNS.interface_topology.filter(key => columns.includes(key))
  }
  if (subsection === 'interface_topology') {
    const vlanKey = columns.includes('vlanid') ? 'vlanid' : 'tag'
    const zoneKey = columns.includes('security_zone') ? 'security_zone' : 'zone'
    const selected = new Set(['name', 'alias', 'kind', 'ip', 'status', 'allowaccess'])
    if (columns.includes(vlanKey)) selected.add(vlanKey)
    if (columns.includes(zoneKey)) selected.add(zoneKey)
    if (hasMultipleVdoms(rows)) selected.add('vdom')
    return columns.filter((key) => selected.has(key) && INTERFACE_DEFAULT_COLUMNS.has(key))
  }
  if (vendor === 'palo_alto' && PANOS_COLUMNS[subsection]) return filterVdom(columns.filter((key) => PANOS_COLUMNS[subsection].includes(key)))
  if (vendor === 'fortigate' && subsection === 'ssl_vpn_portals' && !columns.includes('resolved_ip_pools')) {
    return filterVdom(columns.filter(key => key === 'ip_pools' || FORTIGATE_COLUMNS.ssl_vpn_portals.includes(key)))
  }
  const preferred = vendor === 'fortigate' ? FORTIGATE_COLUMNS[subsection]
    : vendor === 'cisco_ftd' ? CISCO_FTD_COLUMNS[subsection]
      : vendor === 'checkpoint' ? CHECKPOINT_COLUMNS[subsection]
        : undefined
  const selected = preferred ? columns.filter((key) => preferred.includes(key)) : []
  if (selected.length) {
    const filtered = vendor === 'checkpoint' && subsection === 'nat' && !rows.some(row => hasReportedValue(row.rule_order))
      ? selected.filter((key) => key !== 'rule_order')
      : selected
    return filterVdom(filtered)
  }
  // Essential decision/identity fields remain visible even when unreported.
  const populated = columns.filter(key => REQUIRED_COLUMNS.has(key) || key === 'vdom' || key === 'scope' || rows.some(row => hasReportedValue(row[key])))
  return filterVdom(populated.length ? populated.slice(0, 8) : columns.slice(0, 1))
}

/** Initial visibility is independent of the complete column chooser and detail data. */
export function defaultColumns(rows: ReportRow[], subsection = '', vendor = '', precomputedColumns?: string[]): string[] {
  const available = (precomputedColumns ?? rowColumns(rows, subsection, vendor)).filter(key => key !== 'schema_version')
  if (subsection === 'source_inventory' && rows.some(row => row.diagnostic_status != null || row.source_path != null)) return ['source_path', 'name', 'extraction_status'].filter(key => available.includes(key))
  if (subsection === 'extraction_coverage' && vendor === 'fortigate' && rows.some(row => row.diagnostic_status != null)) {
    return ['source_path', 'status', 'source_records', 'typed_objects', 'source_only_records', 'model_gaps'].filter(key => available.includes(key))
  }
  if (subsection === 'extraction_coverage' && vendor !== 'fortigate' && rows.some(row => row.measurement_unit != null)) {
    const fields = rows.some(row => row.measurement_unit === 'FIELD')
      ? ['source_path', 'status', 'occurrences', 'measurement_unit']
      : ['source_path', 'status', 'source_records', 'typed_objects', 'source_only_records', 'model_gaps', 'occurrences', 'measurement_unit']
    return fields.filter(key => available.includes(key))
  }
  const defaults = schemaDefaultColumns(rows, subsection, vendor, available)
  const parentColumn = subsection === 'interface_topology' ? ['hierarchy_parent', 'parent'].find(key => available.includes(key) && rows.some(row => hasReportedValue(row[key]))) : undefined
  if (parentColumn && !defaults.includes(parentColumn)) defaults.splice(Math.max(1, defaults.indexOf('kind') + 1), 0, parentColumn)
  const addressSection = subsection === 'addresses' || subsection === 'addresses_ipv6'
  const semanticAddress = addressSection && available.includes('address_kind')
  // Policy, projected identity/profile summaries and specialized topology logic
  // already apply semantic selection; do not replace their fields.
  if (isPolicyDefaultSection(subsection, vendor)
    || identityDefaultColumns(subsection, vendor, rows.some(row => row.identity_reference_coverage != null))
    || (rows[0]?.usage_status && profileFields[subsection])
    || (subsection === 'interface_topology' && (available.includes('security_zone') || !['checkpoint', 'juniper_srx'].includes(vendor)))
    || (subsection === 'interfaces' && vendor === 'palo_alto' && available.includes('interface_management_access'))) return defaults

  if (!['fortigate', 'palo_alto', 'juniper_srx', 'cisco_ftd', 'checkpoint', 'cisco_asa'].includes(vendor) && !semanticAddress) return defaults
  const configured = CORE_COLUMNS[vendor]?.[subsection]
  const context = new Set(['vdom', 'scope', 'domain_id', 'device_name', 'device_id', 'package', 'layer'])
  const diagnostic = ['unresolved_references', 'extraction_coverage', 'source_inventory', 'collection_coverage', 'fmc_coverage', 'group_inheritance', 'inheritance', 'juniper_reference_compatibility'].includes(subsection)
  const meaningfulContext = (key: string) => {
    if (key === 'vdom') return !shouldHideRootOnlyVdom(rows) && rows.some(row => hasReportedValue(row[key]))
    return rows.some(row => hasReportedValue(row[key])) && (diagnostic || hasDistinctValues(rows, key))
  }
  const technical = new Set(['source_id', 'source_plane', 'source_context', 'source_attributes', 'source_identity', 'source_line_number', 'start_line_number', 'end_line_number', 'additional_settings', 'explicit_fields', 'native_rule_id', 'native_source_id', 'topology_issues', 'topology_relationships', 'topology_id', 'source_evidence', 'uuid', 'object_id', 'description', 'comment', 'comments'])
  const selected = (configured ?? (semanticAddress ? ['name', 'address_kind', 'value', 'normalized_value'] : defaults)).filter(key => available.includes(key) && (!context.has(key) || meaningfulContext(key))
    && (configured != null || diagnostic || !technical.has(key)))
  // Check Point may report distinct IPv4/IPv6 definitions. Never hide a
  // reported native definition simply because the generic value also exists.
  if (vendor === 'checkpoint' && subsection === 'addresses') {
    for (let index = selected.length - 1; index >= 0; index--) {
      if (/^ipv[46]_/.test(selected[index]) && !rows.some(row => hasReportedValue(row[selected[index]]))) selected.splice(index, 1)
    }
  }
  if (semanticAddress) {
    const native = selected.indexOf('type')
    if (native >= 0) selected.splice(native, 1, 'address_kind')
    else if (!selected.includes('address_kind')) selected.splice(Math.min(1, selected.length), 0, 'address_kind')
    if (selected.includes('value') && selected.includes('normalized_value')) selected.splice(selected.indexOf('normalized_value'), 1)
    if (!selected.includes('value') && !selected.includes('normalized_value') && available.includes('normalized_value')) selected.push('normalized_value')
  }
  if (vendor === 'fortigate' && subsection === 'addresses' && !semanticAddress && available.includes('type')) {
    selected.splice(Math.min(1, selected.length), 0, 'type')
  }
  if (vendor === 'palo_alto' && subsection === 'nat') {
    for (const [raw, display] of PANOS_NAT_DISPLAY_ALIASES) {
      if (!available.includes(display) || !rows.every(row => !hasReportedValue(row[raw]) || hasReportedValue(row[display]))) continue
      const index = selected.indexOf(raw)
      if (index >= 0) selected.splice(index, 1, display)
    }
    for (const key of ['scope', 'rulebase_position']) if (available.includes(key) && !selected.includes(key) && rows.some(row => ['pre', 'post'].includes(String(row.rulebase_position)) || hasReportedValue(row.device_group))) selected.splice(1, 0, key)
  }
  if (vendor === 'cisco_ftd' && subsection === 'vpn_tunnels' && selected.includes('endpoints') && rows.every(row => hasReportedValue(row.endpoints))) {
    const peer = selected.indexOf('peer')
    if (peer >= 0) selected.splice(peer, 1)
  }
  // Retain meaningful scope even if it is not part of the compact schema.
  const scopes = available.filter(key => context.has(key) && key !== 'device_id' && meaningfulContext(key))
  const result = [...new Set([...selected.slice(0, 1), ...scopes, ...selected.slice(1)])]
  if (parentColumn && !result.includes(parentColumn)) result.splice(Math.max(1, result.indexOf('kind') + 1), 0, parentColumn)
  if (result.length) return result
  // Sparse reports can contain only optional fields. Keep the table navigable.
  const fallback = defaults.find(key => !context.has(key) && !technical.has(key)) ?? defaults[0] ?? available[0]
  return fallback ? [fallback] : []
}

export function restoreColumnSelection(saved: string[] | undefined, available: string[], preferred: string[], subsection = '', vendor = ''): string[] {
  if (!saved) return preferred
  const renamed = [
    ...(preferred.includes('snat_address_display') ? FORTIGATE_NAT_RENAMED_ALIASES : []),
    ...(preferred.includes('effective_action') ? EFFECTIVE_POLICY_ALIASES : []),
  ]
  const aliases = columnAliases(subsection, vendor)
  const selected = saved.map(key => {
    const renamedTarget = renamed.find(([raw, target]) => raw === key && available.includes(target))?.[1]
    if (renamedTarget) return renamedTarget
    if (available.includes(key)) return key
    return aliases.find(([raw, target]) => raw === key && available.includes(target))?.[1] ?? key
  }).filter(key => available.includes(key))
  if (!selected.length) return preferred
  return [...new Set([available[0], ...selected].filter((key): key is string => Boolean(key)))]
}

export function detailGroups(row: ReportRow, subsection = '', vendor = '') {
  const identity = row.identity_reference_coverage ? IDENTITY_DETAILS[vendor]?.[subsection] : undefined
  const definitions: Array<[string, string[]]> = [
    ['Identity', [...(subsection === 'fsso_groups' ? ['directory_group_name', 'directory_location', 'directory_domain'] : []), 'name', 'policy_id', 'rule_id', 'rule_uuid', 'rule_order', 'source_order', 'source_id', 'route_id', 'policy_name', 'display_name', 'object_name', 'source_name', 'vdom', 'scope', 'Source section']],
    ...(vendor === 'cisco_ftd' ? [['Source scope', ['source_context', 'domain_id', 'device_id', 'device_name',
      'virtual_router_id', 'virtual_router_name', 'parent_policy_id', 'parent_policy_name']]] as Array<[string, string[]]> : []),
    ...(identity ?? (vendor === 'fortigate' ? FORTIGATE_DETAILS[subsection] : vendor === 'palo_alto' ? PANOS_DETAILS[subsection] : vendor === 'juniper_srx' ? JUNIPER_DETAILS[subsection] : undefined)
      ?? [['Reported fields', defaultColumns([row], subsection, vendor)]]),
    [identity ? 'Advanced Configuration' : 'Additional fields', Object.keys(row)],
  ]
  const used = new Set<string>()
  const empty: Array<[string, unknown]> = []
  const groups = definitions.map(([title, keys]) => ({
    title, fields: keys.flatMap((key): Array<[string, unknown]> => {
      if ((row.identity_reference_coverage && (key === 'object_id' || key.startsWith('identity_'))) || key === 'summary_fields' || key === 'profile_dependencies' || key === 'referencing_policies' || key === 'referencing_profile_groups' || used.has(key) || !Object.hasOwn(row, key) || sensitiveKey(key, row[key]) || (subsection === 'interface_topology' && ['topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth', 'hierarchy_parent_index'].includes(key)) || ((vendor === 'palo_alto' || vendor === 'juniper_srx') && key === 'policy_id')) return []
      used.add(key)
      const value = safeValue(row[key], key)
      if (value == null || value === '' || (typeof value === 'object' && Object.keys(value).length === 0)) { empty.push([key, value]); return [] }
      return [[key, value]]
    })
  })).filter((group) => group.fields.length)
  if (empty.length) groups.push({ title: 'Empty / not reported fields', fields: empty })
  return groups
}

export function findingGroupKey(row: ReportRow) {
  return JSON.stringify([row.severity, row.domain, row.field, row.message])
}

export function findingGroups(rows: ReportRow[]) {
  const groups = new Map<string, { key: string; row: ReportRow; count: number }>()
  for (const row of rows) {
    const key = findingGroupKey(row)
    const group = groups.get(key) ?? { key, row, count: 0 }
    group.count++
    groups.set(key, group)
  }
  const rank = (row: ReportRow) => String(row.severity).toLowerCase() === 'error' ? 0 : String(row.severity).toLowerCase() === 'warning' ? 1 : 2
  return [...groups.values()].sort((a, b) => rank(a.row) - rank(b.row) || b.count - a.count)
}

export function matchingSourceRows(rows: ReportRow[], finding: ReportRow) {
  if (Array.isArray(finding.source_identity) && finding.source_identity.length) {
    const identity = JSON.stringify(finding.source_identity)
    return rows.filter((row) => JSON.stringify(row.source_identity) === identity)
  }
  const scope = finding.scope ?? finding.vdom
  const stableIds = [finding.source_id, finding.rule_id].filter((value) => value != null).map(String)
  const findingNames = [finding.object_name, finding.policy_id,
  String(finding.object_name ?? '').replace(/^policy\s+/i, '')].filter((value) => value != null).map(String)
  return rows.filter((row) => {
    const rowIds = [row.source_id, row.rule_id].filter((value) => value != null).map(String)
    const names = [row.name, row.display_name, row.object_name, row.policy_name, row.policy_id,
    row.source_policy_id, row.route_id].filter((value) => value != null).map(String)
    const identityMatches = stableIds.length
      ? stableIds.some((id) => rowIds.includes(id))
      : findingNames.some((name) => names.includes(name))
    return identityMatches && (scope == null || (row.scope ?? row.vdom) === scope)
  })
}

export function downloadCsvRows(
  columns: string[],
  rows: ReportRow[],
  filename: string,
  headerLookup: (col: string) => string = fieldLabel,
  subsection = '',
) {
  writeCsvRows(csvColumnsForRows(columns, rows, subsection), rows, filename, headerLookup, subsection)
}

export function csvColumnsForRows(columns: string[], rows: ReportRow[], subsection = '') {
  if (subsection === 'fsso_groups') {
    // Human-readable columns are not unique directory identities. Always retain
    // the original configured identifier and available scope/connector evidence.
    return [...new Set([...columns, ...['name', 'vdom', 'server_name', 'id'].filter(key => rows.some(row => Object.hasOwn(row, key)))])]
  }
  const topologyIdentity = ['topology_id', 'name', 'vdom']
  const topologyRelationships = ['parent', 'hierarchy_parent', 'relationship_type', 'aggregate', 'members', 'physical_interfaces', 'topology_path']
  const isTopology = rows.some((row) => Object.hasOwn(row, 'topology_id') && Object.hasOwn(row, 'physical_interfaces'))
  const switchPortIdentity = ['topology_identity', 'switch_id', 'port_name', 'vdom']
  const switchPortRelationships = ['trunk_members', 'trunk_member_of', 'vlan_relationships', 'mclag_peer_ids', 'relationship_issues']
  const switchEdgeIdentity = ['source_id', 'relationship_type', 'target_id', 'resolution', 'evidence', 'operational_status', 'vdom']
  const isSwitchPort = rows.some((row) => Object.hasOwn(row, 'topology_identity') && Object.hasOwn(row, 'relationship_issues'))
  const isSwitchEdge = rows.some((row) => Object.hasOwn(row, 'source_id') && Object.hasOwn(row, 'resolution') && Object.hasOwn(row, 'operational_status'))
  const mandatory = isTopology
    ? [...topologyIdentity, ...topologyRelationships]
    : isSwitchPort ? [...switchPortIdentity, ...switchPortRelationships]
      : isSwitchEdge ? switchEdgeIdentity : []
  return mandatory.length
    ? [...new Set([...mandatory.filter((key) => rows.some((row) => Object.hasOwn(row, key))), ...columns])]
    : columns
}
