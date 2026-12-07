export type ReportRow = Record<string, unknown>

const SENSITIVE_KEY = /raw_extra|password(?!_configured$)|secret(?!_configured$)|credential(?!_configured$)|token(?!_configured$)|private.?key(?!_configured$)|psk(?!_configured$)/i
const AUTHENTICATION_METADATA = new Set([
  'password_label', 'save_user_credentials', 'domain_credentials', 'user_credential_or_client_cert_required',
  'fortitoken', 'passwd_policy', 'passwd_time', 'password_policy', 'password_profile', 'admin_password_policy',
  'password_policy_scope', 'password_expiry_warning', 'password_renewal', 'password_encoding', 'reuse_password',
  'login_password_change', 'login_passwd_change', 'password_protected', 'expiration_period',
  'expiration_warning_period', 'post_expiration_grace_period', 'post_expiration_admin_login_count',
  'minimum_length', 'password_history_count', 'new_password_differs_by_characters',
])
function sensitiveKey(key: string, value?: unknown) {
  return SENSITIVE_KEY.test(key) && !(AUTHENTICATION_METADATA.has(key.replaceAll('-', '_')) && (value == null || typeof value === 'string' || typeof value === 'boolean' || typeof value === 'number'))
}
export function asRecord(value: unknown): ReportRow {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as ReportRow : {}
}
export function asRows(value: unknown): ReportRow[] {
  return Array.isArray(value) ? value.filter((row): row is ReportRow => row !== null && typeof row === 'object' && !Array.isArray(row)) : []
}
export function safeValue(value: unknown, key = ''): unknown {
  if (key && sensitiveKey(key, value)) return undefined
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) {
    let changed = false
    const result: unknown[] = []
    for (let i = 0; i < value.length; i++) {
      const item = value[i]
      const next = safeValue(item)
      if (next !== item) changed = true
      if (next !== undefined) result.push(next)
      else changed = true
    }
    return changed ? result : value
  }
  let changed = false
  const record = value as ReportRow
  const result: ReportRow = {}
  for (const name in record) {
    if (!Object.hasOwn(record, name)) continue
    const item = record[name]
    if (sensitiveKey(name, item)) {
      changed = true
      continue
    }
    const next = safeValue(item, name)
    if (next !== item) changed = true
    result[name] = next
  }
  return changed ? result : value
}

// Rows remain immutable for the lifetime of a source preview.
const reportSearchIndex = new WeakMap<ReportRow, string>()
export function reportSearchText(row: ReportRow): string {
  const cached = reportSearchIndex.get(row)
  if (cached !== undefined) return cached
  const text = JSON.stringify(row, (key, value) => (key && sensitiveKey(key, value) ? undefined : value)).toLowerCase()
  reportSearchIndex.set(row, text)
  return text
}

export const FORTIGATE_CORE_WIFI_SWITCH_TABS = [
  'wireless_wtps',
  'wireless_vaps',
  'wtp_profiles',
  'wids_profiles',
  'managed_switches',
  'switch_port_policies',
  'nac_policies',
] as const

const SECTION_KEYS: Record<string, string[]> = {
  'Policies & NAT': [
    'policies', 'security_policies', 'security_rules', 'default_security_rules',
    'nat', 'nat_rules', 'translations', 'central_snat', 'vips', 'vip_groups', 'ip_pools',
    'proxy_policies', 'auth_policies', 'local_in_policies', 'access_control_policies', 'access_rules',
    'sdwan_rules', 'qos_rules', 'pbf_rules', 'decryption_rules',
    'tunnel_inspect_rules', 'app_override_rules', 'authentication_rules', 'dos_rules',
  ],
  Objects: [
    'addresses', 'addresses_ipv6', 'address_groups', 'address6_templates', 'wildcard_fqdns',
    'services', 'service_groups', 'service_categories',
    'schedules', 'schedule_groups', 'time_ranges',
    'network_objects', 'network_groups', 'protocol_port_objects',
    'protocol_options', 'per_ip_shapers', 'traffic_shapers', 'virtual_servers', 'ldb_monitors',
    'applications', 'application_groups', 'regions', 'external_lists', 'custom_url_categories',
    'data_patterns', 'custom_threats', 'tags', 'device_objects', 'hip_objects', 'hip_profiles',
    'session_helpers', 'external_resources', 'firewall_regions', 'vendor_macs',
  ],
  'Interfaces & Network': [
    'interfaces', 'interface_topology', 'sdwan', 'interface_imports', 'zones', 'vlans', 'virtual_wires',
    'routes', 'static_routes', 'routing_instances', 'virtual_routers', 'logical_routers',
    'router_settings', 'router_bgp', 'router_ospf', 'router_ospf6', 'router_rip',
    'policy_routes', 'prefix_lists', 'route_maps', 'aspath_lists', 'community_lists', 'router_multicast',
    'dhcp_servers', 'dns_proxies', 'management_profiles', 'qos_interfaces', 'qos_profiles',
    'zone_protection_profiles', 'monitor_profiles', 'lldp_profiles', 'bfd_profiles',
  ],
  'Security Profiles': [
    'security_profile_groups', 'profile_groups', 'vulnerability_profiles', 'ips_sensors', 'ips_settings',
    'antivirus_profiles', 'anti_spyware_profiles', 'webfilter_profiles', 'urlfilter_tables',
    'webfilter_local_categories', 'webfilter_local_ratings', 'webfilter_overrides',
    'dnsfilter_profiles', 'application_lists', 'file_filter_profiles', 'emailfilter_profiles',
    'voip_profiles', 'waf_profiles', 'ssl_ssh_profiles',
    'url_filtering_profiles', 'file_blocking_profiles', 'wildfire_profiles', 'data_filtering_profiles',
    'dos_protection_profiles', 'decryption_profiles',
  ],
  VPN: [
    'vpn_inspector', 'vpn_tunnels', 'vpn_phase2', 'policy_vpn_phase1', 'policy_vpn_phase2',
    'ssl_vpn_settings', 'ssl_vpn_realms', 'ssl_vpn_bookmarks', 'ssl_vpn_portals',
    'ssl_vpn_clients', 'ssl_vpn_host_check_software',
    'ike_gateways', 'ike_crypto_profiles', 'ipsec_crypto_profiles', 'ipsec_tunnels', 'gre_tunnels',
    'globalprotect_portals', 'globalprotect_gateways', 'gp_clientless_apps', 'gp_clientless_app_groups', 'gp_mdms',
    'kmip_servers',
  ],
  'Users & Auth': [
    'local_users', 'guest_users', 'local_user_groups', 'user_groups', 'dynamic_user_groups', 'group_mappings',
    'ldap_servers', 'radius_servers', 'tacacs_servers', 'fsso_servers', 'fsso_pollings',
    'fortitokens', 'user_settings', 'password_policies',
    'radius_server_profiles', 'ldap_server_profiles', 'tacplus_server_profiles',
    'kerberos_server_profiles', 'saml_idp_server_profiles', 'mfa_server_profiles',
    'authentication_profiles', 'authentication_sequences', 'certificates', 'ssl_tls_service_profiles',
    'password_complexities', 'password_profiles', 'user_id_agents', 'user_id_settings',
    'administrators', 'admin_roles', 'admin_profiles', 'kerberos_keytabs', 'saml_servers',
  ],
  'WiFi & Switch': [
    ...FORTIGATE_CORE_WIFI_SWITCH_TABS,
    'switch_lldp_profiles', 'switch_qos_policies', 'switch_vlan_policies',
  ],
  'System & Logs': [
    'system_global', 'system_dns', 'system_ntp', 'system_settings', 'device_setup_settings',
    'ha_config', 'ha_configs', 'system_password_policies', 'system_storages',
    'snmp_sysinfo', 'snmp_communities', 'snmp_users', 'fortiguard',
    'syslog_settings', 'fortianalyzer_settings', 'log_fortiguard_settings',
    'log_memory_settings', 'log_disk_settings', 'log_settings', 'log_threat_weights',
    'log_forwarding_profiles', 'log_setting_categories',
    'syslog_server_profiles', 'email_server_profiles', 'snmptrap_server_profiles',
    'http_server_profiles', 'netflow_server_profiles', 'scp_server_profiles', 'ssh_server_profiles',
  ],
  'Diagnostics & Coverage': ['unresolved_references', 'references', 'relationships', 'extraction_coverage', 'source_inventory'],
}

export type SubtypeFilter = {
  id: string
  label: string
  count: number
}

function addressSubtype(row: ReportRow): string {
  const raw = String(row.type ?? row.address_type ?? '').trim().toLowerCase()
  if (!raw) return 'other'
  if (/^(ipmask|subnet|ip-netmask|netmask|cidr|host|ip|ip4|ip6|ip-prefix)$/.test(raw)) return 'subnet'
  if (/^(iprange|ip-range|range)$/.test(raw)) return 'range'
  if (raw === 'fqdn') return 'fqdn'
  if (/^(interface-subnet|interface_subnet)$/.test(raw)) return 'interface_subnet'
  if (/^(wildcard|wildcard-fqdn|ip-wildcard|host-regex)$/.test(raw)) return 'wildcard'
  return 'other'
}

function serviceSubtype(row: ReportRow): string {
  const raw = String(row.protocol ?? row.type ?? '').trim().toLowerCase()
  if (!raw) return 'other'
  if (raw.includes('icmp')) return 'icmp'
  if (/(tcp|udp|sctp)/.test(raw)) return 'tcp_udp'
  return 'other'
}

export function rowSubtypeId(subsectionKey: string, row: ReportRow): string {
  if (subsectionKey === 'addresses' || subsectionKey === 'addresses_ipv6') return addressSubtype(row)
  if (subsectionKey === 'services') return serviceSubtype(row)
  return 'all'
}

export function subtypeFilterTabs(subsectionKey: string, rows: ReportRow[]): SubtypeFilter[] {
  if (!rows.length) return []
  const labels: Record<string, Record<string, string>> = {
    addresses: {
      subnet: 'Subnet / IP Mask',
      range: 'IP Range',
      fqdn: 'FQDN',
      interface_subnet: 'Interface Subnet',
      wildcard: 'Wildcard / Regex',
      other: 'Other',
    },
    addresses_ipv6: {
      subnet: 'Subnet / Prefix',
      range: 'IP Range',
      fqdn: 'FQDN',
      interface_subnet: 'Interface Subnet',
      wildcard: 'Wildcard / Regex',
      other: 'Other',
    },
    services: {
      tcp_udp: 'TCP / UDP',
      icmp: 'ICMP',
      other: 'Other',
    },
  }
  const map = labels[subsectionKey]
  if (!map) return []
  const counts = new Map<string, number>()
  for (const row of rows) {
    const id = rowSubtypeId(subsectionKey, row)
    counts.set(id, (counts.get(id) ?? 0) + 1)
  }
  const buckets = Object.entries(map)
    .filter(([id]) => (counts.get(id) ?? 0) > 0)
    .map(([id, label]) => ({ id, label, count: counts.get(id) ?? 0 }))
  if (buckets.length < 2) return []
  return [{ id: 'all', label: 'All', count: rows.length }, ...buckets]
}

export function reportSections(sections: ReportRow) {
  const groups: Array<{ label: string; subsections: Array<{ key: string; rows: ReportRow[] }>; rows: ReportRow[] }> = []
  for (const [key, value] of Object.entries(sections)) {
    if (key === 'validation') continue
    const normalized = key.toLowerCase().replace(/[ -]/g, '_')
    const label = Object.entries(SECTION_KEYS).find(([, keys]) => keys.includes(normalized))?.[0] ?? 'Additional sections'
    let group = groups.find((item) => item.label === label)
    if (!group) { group = { label, subsections: [], rows: [] }; groups.push(group) }
    const values = Array.isArray(value) ? value : [value]
    const rows = values.map((item) => ({ ...asRecord(safeValue(item)), ...(item === null || typeof item !== 'object' || Array.isArray(item) ? { value: safeValue(item) } : {}), 'Source section': key }))
    group.subsections.push({ key, rows })
    group.rows.push(...rows)
  }
  for (const group of groups) {
    const preferred = SECTION_KEYS[group.label] ?? []
    group.subsections.sort((a, b) => {
      const rank = (key: string) => { const index = preferred.indexOf(key.toLowerCase().replace(/[ -]/g, '_')); return index < 0 ? preferred.length : index }
      return rank(a.key) - rank(b.key)
    })
  }
  return groups
}

export function reportSectionRowCount(section: ReturnType<typeof reportSections>[number] | undefined) {
  if (!section) return null
  if (section.label === 'Interfaces & Network') {
    const iface = section.subsections.find((item) => item.key.toLowerCase().replace(/[ -]/g, '_') === 'interfaces')
    if (iface) return iface.rows.length
    if (section.subsections.some((item) => item.key.toLowerCase().replace(/[ -]/g, '_') === 'interface_topology')) return null
  }
  return section.rows.length
}

export function interfaceTopologyRows(inventory: ReportRow[], topology: ReportRow[]) {
  const topologyByName = new Map<unknown, number>()
  for (const item of topology) {
    if (item.name != null) topologyByName.set(item.name, (topologyByName.get(item.name) ?? 0) + 1)
  }
  const inventoryByName = new Map<unknown, ReportRow[]>()
  for (const item of inventory) {
    if (item.name == null) continue
    let list = inventoryByName.get(item.name)
    if (!list) { list = []; inventoryByName.set(item.name, list) }
    list.push(item)
  }
  return topology.map((row) => {
    if (row.name == null) return row
    const candidates = inventoryByName.get(row.name)
    if (!candidates?.length) return row
    const rowScope = row.vdom ?? row.scope
    const uniqueByName = topologyByName.get(row.name) === 1 && candidates.length === 1
    let match: ReportRow | null = null
    for (const item of candidates) {
      const itemScope = item.vdom ?? item.scope
      const matched = rowScope != null && itemScope != null ? rowScope === itemScope : uniqueByName
      if (!matched) continue
      if (match !== null) return row
      match = item
    }
    if (!match) return row
    const merged: ReportRow = { ...row }
    for (const key in match) {
      if (Object.hasOwn(match, key) && key !== 'Source section') merged[key] = match[key]
    }
    merged['Source section'] = row['Source section']
    return merged
  })
}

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

export function compactValue(value: unknown): string {
  if (value === undefined) return 'Unknown / not reported'
  if (value === null) return 'Null / not reported'
  if (value === '') return '(empty string)'
  if (Array.isArray(value)) return value.length ? `${value.length} items` : '(empty list)'
  if (typeof value === 'object') {
    const count = Object.keys(value).length
    return count === 0 ? '—' : `${count} fields`
  }
  return String(value)
}

const CISCO_FTD_COLUMNS: Record<string, string[]> = {
  policies: ['policy_id', 'policy_name', 'rule_id', 'name', 'position', 'domain_id', 'device_name', 'source_interfaces', 'source_addresses', 'destination_interfaces', 'destination_addresses', 'services', 'action'],
  nat: ['policy_id', 'policy_name', 'rule_id', 'name', 'position', 'sequence', 'domain_id', 'device_name', 'translation_type', 'egress_interfaces', 'translated_addresses'],
  interfaces: ['name', 'device_name', 'device_id', 'domain_id', 'kind', 'ip', 'zone', 'status'],
  interface_topology: ['display_name', 'name', 'device_name', 'device_id', 'domain_id', 'kind', 'ip', 'parent', 'physical_interfaces'],
  addresses: ['name', 'domain_id', 'device_name', 'type', 'value', 'address_family'],
  address_groups: ['name', 'domain_id', 'device_name', 'members'],
  services: ['name', 'domain_id', 'device_name', 'protocol', 'port'],
  service_groups: ['name', 'domain_id', 'device_name', 'members'],
  schedules: ['name', 'domain_id', 'device_name', 'value'],
  routes: ['route_id', 'name', 'domain_id', 'device_name', 'virtual_router_name', 'destination', 'gateway', 'status'],
  vpn_tunnels: ['name', 'domain_id', 'device_name', 'parent_policy_name', 'kind', 'peer'],
}

const FORTIGATE_COLUMNS: Record<string, string[]> = {
  policies: ['policy_id', 'name', 'vdom', 'source_interfaces', 'source_addresses', 'destination_interfaces', 'destination_addresses', 'services', 'action', 'status'],
  proxy_policies: ['policy_id', 'name', 'vdom', 'proxy', 'srcintf', 'srcaddr', 'dstintf', 'dstaddr', 'service', 'action', 'status'],
  auth_policies: ['policy_id', 'name', 'vdom', 'srcintf', 'srcaddr', 'dstaddr', 'active_auth_method', 'sso_auth_method', 'status'],
  interfaces: ['name', 'vdom', 'kind', 'ip', 'parent', 'members', 'role', 'status', 'mtu', 'distance', 'priority'],
  interface_topology: ['display_name', 'name', 'vdom', 'kind', 'ip', 'parent'],
  addresses: ['name', 'vdom', 'type', 'value', 'associated_interface'],
  address_groups: ['name', 'vdom', 'members', 'exclude_members'],
  address6_templates: ['name', 'vdom', 'ip6', 'subnet_segment_count'],
  wildcard_fqdns: ['name', 'vdom', 'wildcard_fqdn', 'comment'],
  local_users: ['name', 'vdom', 'type', 'status', 'two_factor', 'ldap_server', 'radius_server', 'fortitoken'],
  administrators: ['name', 'vdom', 'accprofile', 'vdoms', 'trusthosts', 'remote_auth', 'two_factor'],
  services: ['name', 'vdom', 'protocol', 'port', 'source_port'],
  service_groups: ['name', 'vdom', 'members'],
  routes: ['route_id', 'vdom', 'destination', 'gateway', 'device', 'distance', 'status'],
  policy_routes: ['seq_num', 'vdom', 'address_family', 'input_device', 'src', 'dst', 'gateway', 'output_device', 'action', 'status'],
  router_bgp: ['vdom', 'bgp_as', 'router_id', 'ebgp_multipath', 'ibgp_multipath', 'graceful_restart'],
  router_ospf: ['vdom', 'router_id', 'distance', 'abr_type', 'bfd'],
  prefix_lists: ['name', 'vdom', 'address_family', 'comments'],
  route_maps: ['name', 'vdom', 'comments'],
  nat: ['policy_id', 'policy_name', 'vdom', 'translation_type', 'egress_interfaces', 'pool_names', 'translated_addresses'],
  vips: ['name', 'vdom', 'address_family', 'extip', 'extintf', 'mappedip', 'portforward', 'extport', 'mappedport'],
  virtual_servers: ['name', 'vdom', 'extip', 'extintf', 'extport', 'server_type', 'ldb_method', 'monitor', 'status'],
  vip_groups: ['name', 'vdom', 'address_family', 'interface', 'members'],
  ip_pools: ['name', 'vdom', 'address_family', 'type', 'startip', 'endip', 'associated_interface', 'arp_reply'],
  traffic_shapers: ['name', 'vdom', 'guaranteed_bandwidth', 'maximum_bandwidth', 'bandwidth_unit', 'priority', 'per_policy'],
  ldb_monitors: ['name', 'vdom', 'type', 'port', 'interval', 'timeout', 'retry'],
  antivirus_profiles: ['name', 'vdom', 'feature_set', 'inspection_mode', 'scan_mode', 'comment'],
  webfilter_profiles: ['name', 'vdom', 'feature_set', 'inspection_mode', 'urlfilter_table', 'comment'],
  urlfilter_tables: ['id', 'name', 'vdom', 'comment'],
  dnsfilter_profiles: ['name', 'vdom', 'block_action', 'block_botnet', 'safe_search', 'comment'],
  application_lists: ['name', 'vdom', 'other_application_action', 'deep_app_inspection', 'comment'],
  file_filter_profiles: ['name', 'vdom', 'feature_set', 'log', 'scan_archive_contents', 'comment'],
  emailfilter_profiles: ['name', 'vdom', 'feature_set', 'spam_filtering', 'comment'],
  voip_profiles: ['name', 'vdom', 'feature_set', 'sip_status', 'sip_rtp', 'comment'],
  waf_profiles: ['name', 'vdom', 'extended_log', 'external', 'comment'],
  ssl_ssh_profiles: ['name', 'vdom', 'caname', 'server_cert_mode', 'ssl_exemption_ip_rating', 'comment'],
  profile_groups: ['name', 'vdom', 'av_profile', 'webfilter_profile', 'ips_sensor', 'application_list', 'ssl_ssh_profile'],
  ldap_servers: ['name', 'vdom', 'server', 'port', 'cnid', 'dn', 'secure', 'password_configured'],
  radius_servers: ['name', 'vdom', 'server', 'auth_type', 'radius_port', 'secret_configured'],
  tacacs_servers: ['name', 'vdom', 'server', 'port', 'authen_type', 'secret_configured'],
  fsso_servers: ['name', 'vdom', 'server', 'port', 'type', 'ssl', 'password_configured'],
  fortitokens: ['serial_number', 'vdom', 'status', 'license', 'seed_configured', 'comments'],
  password_policies: ['name', 'vdom', 'minimum_length', 'expire_status', 'expire_days', 'reuse_password'],
  wireless_wtps: ['wtp_id', 'name', 'vdom', 'admin', 'wtp_profile', 'location', 'comment'],
  wireless_vaps: ['name', 'vdom', 'ssid', 'local_bridging', 'vlanid', 'security', 'schedule', 'status', 'passphrase_configured'],
  wtp_profiles: ['name', 'vdom', 'platform', 'ap_country', 'dtls_policy', 'comment'],
  wids_profiles: ['name', 'vdom', 'ap_scan', 'sensor_mode', 'comment'],
  managed_switches: ['switch_id', 'name', 'vdom', 'switch_group', 'status', 'platform', 'sn', 'firmware_provision_version', 'version'],
  switch_port_policies: ['name', 'vdom', 'user_group', 'guest_vlan', 'guest_auth_delay', 'mac_auth_bypass', 'eap_passthru', 'radius_timeout_overwrite', 'fortilink', 'qos_policy', 'vlan_policy'],
  nac_policies: ['name', 'vdom', 'category', 'hw_vendor', 'mac', 'assign_vlan', 'matched_devices', 'switch_group', 'status'],
  system_global: ['hostname', 'alias', 'timezone', 'vdom_mode', 'admintimeout', 'admin_port', 'admin_sport', 'admin_ssh_port'],
  system_dns: ['vdom', 'primary', 'secondary', 'protocol', 'domain', 'dns_over_tls'],
  system_ntp: ['vdom', 'ntpsync', 'type', 'syncinterval', 'server_mode'],
  ha_config: ['mode', 'group_id', 'group_name', 'priority', 'override', 'schedule', 'monitor', 'password_configured'],
  snmp_communities: ['id', 'vdom', 'status', 'community_configured', 'events', 'vdoms'],
  snmp_users: ['name', 'vdom', 'status', 'security_level', 'auth_proto', 'auth_pwd_configured', 'priv_proto', 'priv_pwd_configured'],
  syslog_settings: ['syslog_name', 'vdom', 'status', 'server', 'mode', 'port', 'facility', 'format'],
  fortianalyzer_settings: ['target_name', 'vdom', 'status', 'server', 'source_ip', 'upload_option', 'reliable', 'enc_algorithm'],
  log_fortiguard_settings: ['vdom', 'status', 'upload_option', 'upload_interval', 'enc_algorithm', 'interface'],
  log_settings: ['vdom', 'fwpolicy_implicit_log', 'fwpolicy6_implicit_log', 'local_in_allow', 'local_in_deny_unicast', 'local_out', 'brief_traffic_format'],
  log_threat_weights: ['vdom', 'status', 'blocked_connection', 'failed_connection', 'url_block_detected', 'botnet_connection_detected'],
  system_password_policies: ['vdom', 'status', 'apply_to', 'minimum_length', 'expire_status', 'expire_day', 'reuse_password'],
  system_storages: ['name', 'vdom', 'status', 'media_status', 'device', 'partition', 'size', 'usage'],
  local_in_policies: ['policy_id', 'vdom', 'address_family', 'intf', 'srcaddr', 'dstaddr', 'service', 'action', 'status'],
  certificates: ['name', 'store', 'vdom', 'source', 'ca_identifier', 'private_key_configured', 'password_configured', 'comments'],
  saml_servers: ['name', 'vdom', 'cert', 'entity_id', 'idp_entity_id', 'idp_cert', 'user_name', 'group_name'],
  dhcp_servers: ['id', 'vdom', 'interface', 'status', 'default_gateway', 'netmask', 'lease_time'],
  vpn_tunnels: ['name', 'vdom', 'interface', 'remote_gateway', 'ike_version', 'proposal'],
  vpn_inspector: ['health', 'name', 'vdom', 'remote_gateway', 'ike_version', 'tunnel_interface', 'zones', 'phase2_count', 'route_count', 'policy_count', 'finding_count'],
  vpn_phase2: ['name', 'vdom', 'phase1', 'source_range', 'destination_range', 'proposal', 'pfs'],
  ssl_vpn_bookmarks: ['name', 'vdom', 'owner_name', 'apptype', 'host', 'url'],
  ssl_vpn_portals: ['name', 'vdom', 'tunnel_mode', 'web_mode', 'ip_pools', 'split_tunneling'],
  ssl_vpn_clients: ['name', 'vdom', 'interface', 'server', 'port', 'status', 'psk_configured'],
  schedules: ['name', 'vdom', 'type', 'days', 'start', 'end'],
  source_inventory: ['source_path', 'name', 'vdom', 'cli_scope', 'parent_objects', 'extraction_status', 'start_line_number', 'end_line_number'],
  extraction_coverage: ['source_path', 'status', 'source_records', 'typed_objects', 'source_only_records', 'empty_sections', 'model_gaps', 'typed_with_additional_settings'],
}
const CHECKPOINT_COLUMNS: Record<string, string[]> = {
  addresses: ['name', 'scope', 'type', 'address_family', 'ipv4_value', 'ipv4_mask_length', 'ipv4_range_end', 'ipv6_value', 'ipv6_mask_length', 'value'],
}
const PANOS_COLUMNS: Record<string, string[]> = {
  policies: ['rule_order', 'name', 'scope', 'from_zones', 'source_addresses', 'to_zones', 'destination_addresses', 'application', 'services', 'action', 'disabled'],
  default_security_rules: ['name', 'scope', 'action', 'disabled', 'log_start', 'log_end', 'profile_setting'],
  qos_rules: ['rule_order', 'name', 'scope', 'from_zones', 'to_zones', 'source', 'destination', 'application', 'qos_class', 'disabled'],
  pbf_rules: ['rule_order', 'name', 'scope', 'from_zones', 'from_interfaces', 'source', 'destination', 'action', 'egress_interface', 'nexthop', 'disabled'],
  decryption_rules: ['rule_order', 'name', 'scope', 'from_zones', 'to_zones', 'source', 'destination', 'service', 'action', 'profile', 'disabled'],
  tunnel_inspect_rules: ['rule_order', 'name', 'scope', 'from_zones', 'to_zones', 'source', 'destination', 'tunnel_protocol', 'action', 'profile'],
  app_override_rules: ['rule_order', 'name', 'scope', 'from_zones', 'to_zones', 'source', 'destination', 'protocol', 'port', 'application'],
  authentication_rules: ['rule_order', 'name', 'scope', 'from_zones', 'to_zones', 'source_user', 'authentication_enforcement', 'action', 'disabled'],
  dos_rules: ['rule_order', 'name', 'scope', 'from_zones', 'to_zones', 'source', 'destination', 'action', 'protection', 'disabled'],
  nat: ['rule_order', 'name', 'scope', 'from_zones', 'source_addresses', 'to_zones', 'destination_addresses', 'service', 'source_translation', 'destination_translation', 'dynamic_destination_translation', 'disabled'],
  interface_topology: ['name', 'scope', 'kind', 'ip', 'tag', 'zone', 'virtual_routers'],
  management_profiles: ['name', 'scope', 'protocols', 'permitted_ips'],
  interface_imports: ['name', 'scope', 'interfaces', 'virtual_routers'],
  virtual_routers: ['name', 'scope', 'interfaces', 'bgp', 'ospf', 'ecmp', 'admin_dists'],
  logical_routers: ['name', 'scope', 'vrfs'],
  addresses: ['name', 'scope', 'type', 'value', 'tags', 'description'],
  address_groups: ['name', 'scope', 'members', 'dynamic_filter', 'tags'],
  application_groups: ['name', 'scope', 'members', 'disable_override'],
  regions: ['name', 'scope', 'addresses', 'geo_location'],
  dynamic_user_groups: ['name', 'scope', 'filter', 'tags', 'description'],
  external_lists: ['name', 'scope', 'url', 'certificate_profile', 'username', 'password_configured', 'description'],
  custom_url_categories: ['name', 'scope', 'type', 'list_entries', 'description'],
  antivirus_profiles: ['name', 'scope', 'packet_capture', 'decoders', 'description'],
  anti_spyware_profiles: ['name', 'scope', 'cloud_inline_analysis', 'rules', 'description'],
  url_filtering_profiles: ['name', 'scope', 'allow', 'alert', 'block', 'safe_search_enforcement'],
  file_blocking_profiles: ['name', 'scope', 'rules', 'description'],
  wildfire_profiles: ['name', 'scope', 'rules', 'description'],
  data_filtering_profiles: ['name', 'scope', 'data_capture', 'rules', 'description'],
  dos_protection_profiles: ['name', 'scope', 'type', 'flood', 'resource', 'description'],
  decryption_profiles: ['name', 'scope', 'ssl_forward_proxy', 'ssl_inbound_proxy', 'ssl_protocol_settings'],
  log_forwarding_profiles: ['name', 'scope', 'enhanced_application_logging', 'match_list', 'description'],
  authentication_profiles: ['name', 'scope', 'user_domain', 'username_modifier', 'allow_list'],
  authentication_sequences: ['name', 'scope', 'authentication_profiles', 'use_domain_find_profile'],
  vlans: ['name', 'scope', 'virtual_interface', 'interfaces'],
  virtual_wires: ['name', 'scope', 'interface1', 'interface2', 'tag_allowed'],
  gre_tunnels: ['name', 'scope', 'tunnel_interface', 'local_address', 'peer_address', 'ttl', 'disabled'],
  dns_proxies: ['name', 'scope', 'interfaces', 'default_primary', 'default_secondary', 'cache'],
  zone_protection_profiles: ['name', 'scope', 'flood', 'scan', 'discard_ip_spoof', 'tcp_reject_non_syn'],
  monitor_profiles: ['name', 'scope', 'interval', 'threshold', 'action'],
  lldp_profiles: ['name', 'scope', 'mode', 'snmp_syslog_notification'],
  bfd_profiles: ['name', 'scope', 'mode', 'min_tx_interval', 'min_rx_interval', 'multiplier'],
  system_settings: ['hostname', 'scope', 'ip_address', 'netmask', 'default_gateway', 'timezone', 'domain', 'advanced_routing'],
  ha_configs: ['name', 'scope', 'enabled', 'mode', 'group', 'interface'],
  certificates: ['name', 'scope', 'common_name', 'ca', 'not_valid_before', 'not_valid_after', 'private_key_configured'],
  ssl_tls_service_profiles: ['name', 'scope', 'certificate', 'protocol_settings'],
  radius_server_profiles: ['name', 'scope', 'timeout', 'retries', 'servers', 'secret_configured'],
  ldap_server_profiles: ['name', 'scope', 'ldap_type', 'ssl', 'base', 'bind_dn', 'bind_password_configured', 'servers'],
  tacplus_server_profiles: ['name', 'scope', 'protocol', 'timeout', 'servers', 'secret_configured'],
  syslog_server_profiles: ['name', 'scope', 'servers'],
  email_server_profiles: ['name', 'scope', 'servers'],
  snmptrap_server_profiles: ['name', 'scope', 'version'],
  services: ['name', 'scope', 'protocol', 'port', 'source_port'],
  service_groups: ['name', 'scope', 'members'],
  schedules: ['name', 'scope', 'recurring', 'non_recurring'],
  vpn_tunnels: ['name', 'scope', 'interface', 'ike_gateways', 'ipsec_crypto_profile', 'tunnel_monitor'],
  vpn_inspector: ['health', 'name', 'scope', 'remote_gateway', 'ike_version', 'tunnel_interface', 'zones', 'virtual_router', 'phase2_count', 'route_count', 'policy_count', 'finding_count'],
  ipsec_tunnels: ['name', 'scope', 'tunnel_interface', 'ike_gateways', 'ipsec_crypto_profile', 'tunnel_monitor'],
  vpn_phase2: ['name', 'tunnel', 'scope', 'address_family', 'local', 'remote', 'protocol', 'local_port', 'remote_port'],
  ike_gateways: ['name', 'scope', 'local_interface', 'peer_address', 'ike_version', 'authentication_method', 'pre_shared_key_configured'],
  extraction_coverage: ['domain', 'status', 'source_records', 'typed_objects', 'unknown_paths'],
  source_inventory: ['name', 'scope', 'kind', 'source_path', 'source_order', 'extraction_status', 'values'],
}
export function fieldLabel(key: string) {
  const labels: Record<string, string> = {
    policy_id: 'Policy ID', rule_id: 'Rule ID', route_id: 'Route ID', sdwan: 'SD-WAN',
    domain_id: 'Domain ID', device_id: 'Device ID', device_name: 'Device', virtual_router_name: 'Virtual Router',
    parent_policy_name: 'Parent Policy', vdom: 'VDOM', ip: 'IP / prefix', nat: 'NAT',
    ike_version: 'IKE version', vpn_inspector: 'Site-to-Site Inspector', vpn_tunnels: 'VPN tunnels', vpn_phase2: 'VPN phase 2', ssl_to_ipsec: 'SSL-to-IPSec Assistant',
    tunnel_interface: 'Tunnel interface', virtual_router: 'Virtual router', phase2_count: 'Phase 2', route_count: 'Routes', policy_count: 'Policies', finding_count: 'Checks',
    ssl_vpn_bookmarks: 'SSL VPN bookmarks', status: 'Reported status', review: 'Review',
    vips: 'Virtual IPs', vip_groups: 'VIP groups', ip_pools: 'IP pools', wildcard_fqdns: 'Wildcard FQDNs',
    dhcp_servers: 'DHCP servers', ssl_vpn_portals: 'SSL VPN portals',
    extip: 'External IP', extintf: 'External interface', mappedip: 'Mapped IPs',
    extport: 'External port', mappedport: 'Mapped port', startip: 'Start IP', endip: 'End IP',
    arp_reply: 'ARP reply', accprofile: 'Admin profile', trusthosts: 'Trusted hosts', vdoms: 'Allowed VDOMs',
    ipv4_value: 'IPv4 definition', ipv6_value: 'IPv6 definition', address_family: 'Address family',
    ipv4_mask_length: 'IPv4 mask length', ipv4_range_end: 'IPv4 range end', ipv6_mask_length: 'IPv6 mask length',
    rule_order: 'Rule position', source_order: 'Source inventory order', rule_uuid: 'Rule UUID',
    kind: 'Interface type', vlanid: 'VLAN ID', allowaccess: 'Management access',
    secondary_ips: 'Secondary IPs', vrf: 'VRF', issues: 'Topology issues',
    physical_interfaces: 'Underlying ports', mtu: 'MTU', tcp_mss: 'TCP MSS',
    ha_priority: 'HA priority', snmp_index: 'SNMP index', defaultgw: 'Default gateway',
    lacp_mode: 'LACP mode', lacp_speed: 'LACP speed', management_ip: 'Management IP', dhcp_relay_ip: 'DHCP relay IP',
    system_global: 'System global', system_dns: 'System DNS', system_ntp: 'System NTP',
    ha_config: 'HA configuration', snmp_sysinfo: 'SNMP sysinfo', snmp_communities: 'SNMP communities', snmp_users: 'SNMP users',
    fortiguard: 'FortiGuard', router_bgp: 'BGP router', router_ospf: 'OSPF router', router_ospf6: 'OSPFv3 router', router_rip: 'RIP router',
    policy_routes: 'Policy routes', prefix_lists: 'Prefix lists', route_maps: 'Route maps', aspath_lists: 'AS-path lists',
    community_lists: 'Community lists', router_multicast: 'Multicast router', system_ipam: 'System IPAM', fortiextenders: 'FortiExtenders',
    proxy_policies: 'Proxy policies', auth_policies: 'Authentication policies', traffic_shapers: 'Traffic shapers', ldb_monitors: 'Load balance monitors',
    virtual_servers: 'Virtual servers', antivirus_profiles: 'Antivirus profiles', webfilter_profiles: 'Web filter profiles',
    urlfilter_tables: 'URL filter tables', dnsfilter_profiles: 'DNS filter profiles', application_lists: 'Application lists',
    file_filter_profiles: 'File filter profiles', emailfilter_profiles: 'Email filter profiles', voip_profiles: 'VoIP profiles',
    waf_profiles: 'WAF profiles', ssl_ssh_profiles: 'SSL/SSH inspection', ldap_servers: 'LDAP servers', radius_servers: 'RADIUS servers',
    tacacs_servers: 'TACACS+ servers', fsso_servers: 'FSSO servers', fsso_pollings: 'FSSO polling', fortitokens: 'FortiTokens',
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
    tacplus_server_profiles: ['TACACS+ server profiles'][0], syslog_server_profiles: 'Syslog server profiles',
    email_server_profiles: 'Email server profiles', snmptrap_server_profiles: 'SNMP trap profiles', http_server_profiles: 'HTTP server profiles',
    extraction_coverage: 'Extraction coverage', source_inventory: 'Source inventory'
  }
  return labels[key] ?? key.replace(/_/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase())
}
const TABLE_COLUMN_LABELS: Record<string, string> = {
  policy_id: 'ID',
  rule_id: 'ID',
  route_id: 'ID',
  rule_order: '#',
  source_interfaces: 'Src Intf',
  srcintf: 'Src Intf',
  destination_interfaces: 'Dst Intf',
  dstintf: 'Dst Intf',
  source_addresses: 'Src Addr',
  srcaddr: 'Src Addr',
  destination_addresses: 'Dst Addr',
  dstaddr: 'Dst Addr',
  from_zones: 'Src Zone',
  to_zones: 'Dst Zone',
  logtraffic: 'Log',
  status: 'Status',
  associated_interface: 'Interface',
  egress_interfaces: 'Egress Intf',
  translated_addresses: 'Translated Addr',
  translation_type: 'NAT Type',
}

export function tableColumnLabel(key: string): string {
  return TABLE_COLUMN_LABELS[key] ?? fieldLabel(key)
}

export function columnWidth(key: string) {
  if (['policy_id', 'rule_id', 'route_id', 'id', 'position', 'sequence', 'action', 'status', 'disabled', 'vdom', 'scope', 'distance', 'pfs', 'nat', 'type', 'kind', 'role', 'protocol', 'address_family', 'mode'].includes(key)) return 'short'
  if (['name', 'policy_name', 'display_name'].includes(key)) return 'identity'
  return 'content'
}

const ID_WIDTH_KEYS = new Set([
  'policy_id', 'rule_id', 'route_id', 'id', 'seq_num', 'position', 'sequence',
  'rule_order', 'source_order', 'distance', 'priority', 'mtu', 'vlanid', 'tag',
  'port', 'extport', 'mappedport', 'source_port', 'start_line_number', 'end_line_number',
  'phase2_count', 'route_count', 'policy_count', 'finding_count', 'source_records', 'typed_objects',
])

const BADGE_FLAG_WIDTH_KEYS = new Set([
  'action', 'status', 'disabled', 'vdom', 'scope', 'pfs', 'nat', 'role', 'kind', 'type',
  'protocol', 'logtraffic', 'schedule', 'admin', 'arp_reply', 'mode', 'address_family',
  'ike_version', 'extraction_status', 'health',
])

const INTERFACE_ZONE_WIDTH_KEYS = new Set([
  'source_interfaces', 'destination_interfaces', 'srcintf', 'dstintf', 'from_zones', 'to_zones',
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

function columnWidthBounds(key: string): [number, number] {
  const normalized = key.toLowerCase()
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
  options?: { label?: string; getValue?: (row: ReportRow) => unknown },
): number {
  const [minPx, maxPx] = columnWidthBounds(key)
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
  const badgePad = BADGE_POTENTIAL_KEYS.has(key.toLowerCase()) ? 12 : 0
  const contentPx = charLen * charWidth + 14 + badgePad

  const label = options?.label ?? tableColumnLabel(key)
  const words = label.trim().split(/\s+/).filter(Boolean)
  const maxWordLen = words.length ? Math.max(...words.map((w) => w.length)) : 0
  const halfLen = Math.ceil(label.length / 2)
  const headerPx = Math.max(maxWordLen, halfLen) * 6.4 + 14

  return Math.round(Math.min(maxPx, Math.max(minPx, contentPx, headerPx)))
}

const MONO_COLUMNS = new Set([
  'ip', 'value', 'ipv4_value', 'ipv6_value', 'destination', 'gateway', 'remote_gateway',
  'extip', 'mappedip', 'startip', 'endip', 'port', 'source_port', 'extport', 'mappedport',
  'vlanid', 'tag', 'rule_uuid', 'source_path', 'local', 'remote', 'peer_address', 'peer',
  'policy_id', 'rule_id', 'route_id', 'rule_order', 'source_order', 'start_line_number', 'end_line_number',
])

export function isMonoColumn(key: string): boolean {
  return MONO_COLUMNS.has(key.toLowerCase())
}

export function cellBadgeVariant(key: string, value: unknown): 'allow' | 'deny' | 'warn' | 'info' | 'purple' | 'muted' | null {
  if (value == null || typeof value === 'object') return null
  const col = key.toLowerCase()
  const val = String(value).trim().toLowerCase()
  if (!val) return null

  if (col === 'action') {
    if (val === 'accept' || val === 'allow' || val === 'pass' || val === 'exempt' || val === ' trust') return 'allow'
    if (val === 'deny' || val === 'drop' || val === 'block' || val.startsWith('reset') || val === 'reject') return 'deny'
    if (val === 'alert' || val === 'warning' || val === 'monitor' || val === 'authenticate') return 'warn'
  }
  if (col === 'status' || col === 'extraction_status' || col === 'admin' || col === 'ap_scan') {
    if (val === 'enable' || val === 'enabled' || val === 'up' || val === 'online' || val === 'true' || val === 'typed' || val === 'complete' || val === 'success') return 'allow'
    if (val === 'disable' || val === 'disabled' || val === 'down' || val === 'offline' || val === 'false' || val === 'failed') return 'deny'
    if (val === 'partial' || val === 'source_only' || val === 'warning' || val === 'model_gap') return 'warn'
  }
  if (col === 'mac_auth_bypass' || col === 'eap_passthru' || col === 'radius_timeout_overwrite') {
    if (val === 'enable' || val === 'enabled' || val === 'true') return 'allow'
    if (val === 'disable' || val === 'disabled' || val === 'false') return 'muted'
  }
  if (col === 'disabled') {
    if (val === 'yes' || val === 'true') return 'deny'
    if (val === 'no' || val === 'false') return 'allow'
  }
  if (col === 'kind' || col === 'type' || col === 'role') {
    if (val === 'zone') return 'muted'
    if (val.includes('vlan') || val.includes('sub') || val === 'tunnel' || val === 'loopback') return 'purple'
    if (val.includes('switch') || val === 'aggregate' || val === 'redundant' || val === 'ae') return 'info'
  }
  return null
}

export function rowSemanticClass(row: ReportRow, subsection = ''): string {
  const status = String(row.status ?? '').trim().toLowerCase()
  const admin = String(row.admin ?? '').trim().toLowerCase()
  const disabled = String(row.disabled ?? '').trim().toLowerCase()
  const action = String(row.action ?? '').trim().toLowerCase()
  const kind = String(row.kind ?? row.type ?? '').trim().toLowerCase()
  const extraction = String(row.extraction_status ?? '').trim().toUpperCase()

  if (status === 'disable' || status === 'disabled' || admin === 'disable' || admin === 'disabled' || row.status === false || disabled === 'yes' || row.disabled === true) {
    return 'row-danger'
  }
  if (action === 'deny' || action === 'drop' || action === 'block' || action.startsWith('reset')) {
    return 'row-danger'
  }
  if ((Array.isArray(row.issues) && row.issues.length > 0) || extraction === 'PARTIAL' || extraction === 'SOURCE_ONLY') {
    return 'row-warn'
  }
  if (subsection === 'interfaces' || subsection === 'interface_topology') {
    if (kind === 'zone') return 'row-zone'
    if (kind.includes('switch') || kind === 'aggregate' || kind === 'redundant' || kind === 'ae') return 'row-info'
    if (kind.includes('vlan') || kind.includes('sub') || kind === 'tunnel' || row.vlanid != null || row.tag != null) return 'row-sub'
  }
  if (action === 'accept' || action === 'allow' || action === 'pass' || action === 'exempt') {
    return 'row-success'
  }
  return ''
}

export function sectionLegend(subsection: string, rows: ReportRow[]): Array<{ label: string; variant: string }> {
  if (!rows.length) return []
  const sub = subsection.toLowerCase()
  if (sub === 'interfaces' || sub === 'interface_topology') {
    return [
      { label: 'Zone', variant: 'muted' },
      { label: 'Switch / Aggregate', variant: 'info' },
      { label: 'VLAN / Tunnel / Sub-interface', variant: 'purple' },
      { label: 'Topology Issue', variant: 'warn' },
      { label: 'Disabled', variant: 'danger' },
    ]
  }
  if (sub.includes('polic') || sub.includes('rule')) {
    return [
      { label: 'Allow / Accept', variant: 'success' },
      { label: 'Deny / Drop / Disabled', variant: 'danger' },
    ]
  }
  if (sub === 'source_inventory' || sub === 'extraction_coverage') {
    return [
      { label: 'Typed / Complete', variant: 'success' },
      { label: 'Source-Only / Partial', variant: 'warn' },
    ]
  }
  if (sub === 'wireless_vaps') {
    return [
      { label: 'Enabled SSID', variant: 'default' },
      { label: 'Disabled SSID', variant: 'danger' },
    ]
  }
  const hasDanger = rows.some((r) => rowSemanticClass(r, subsection) === 'row-danger')
  const hasWarn = rows.some((r) => rowSemanticClass(r, subsection) === 'row-warn')
  const items: Array<{ label: string; variant: string }> = []
  if (hasWarn) items.push({ label: 'Attention / Partial', variant: 'warn' })
  if (hasDanger) items.push({ label: 'Disabled / Blocked', variant: 'danger' })
  return items
}
export function rowColumns(rows: ReportRow[], subsection = '', vendor = '') {
  const seen = new Set<string>()
  for (const row of rows) {
    for (const key of Object.keys(row)) {
      if (
        seen.has(key)
        || key === 'Source section'
        || key === 'review'
        || key === 'unset_fields'
        || (subsection === 'interface_topology' && key === 'display_name')
        || (vendor === 'palo_alto' && key === 'policy_id')
        || (subsection !== 'source_inventory' && (key === 'cli_vdom' || key === 'cli_scope'))
        || sensitiveKey(key, row[key])
      ) continue
      seen.add(key)
    }
  }
  const keys = [...seen]
  if (!keys.length && rows.length) return ['Source section']
  const identity = vendor === 'palo_alto' && PANOS_COLUMNS[subsection] || (subsection === 'interface_topology'
    ? ['name', 'display_name', 'vdom', 'domain_id', 'device_name', 'device_id', 'scope', 'kind', 'role', 'ip', 'vlanid', 'zone', 'virtual_routers', 'vrf', 'status', 'issues', 'prefix', 'parent', 'members', 'aggregate', 'physical_interfaces', 'path', 'topology_path']
    : vendor === 'fortigate' && FORTIGATE_COLUMNS[subsection]
    || vendor === 'cisco_ftd' && CISCO_FTD_COLUMNS[subsection]
    || vendor === 'checkpoint' && CHECKPOINT_COLUMNS[subsection]
    || ['name', 'policy_id', 'rule_id', 'route_id', 'display_name', 'policy_name', 'domain_id', 'device_name', 'device_id', 'vdom', 'scope'])
  return [...identity.filter((key) => keys.includes(key)), ...keys.filter((key) => !identity.includes(key))]
}
const INTERFACE_DEFAULT_COLUMNS = new Set([
  'name', 'vdom', 'domain_id', 'device_name', 'device_id', 'scope',
  'kind', 'role', 'ip', 'vlanid', 'zone', 'virtual_routers', 'vrf', 'status', 'issues',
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

export function defaultColumns(rows: ReportRow[], subsection = '', vendor = '', precomputedColumns?: string[]) {
  const columns = precomputedColumns ?? rowColumns(rows, subsection, vendor)
  const hideRootVdom = shouldHideRootOnlyVdom(rows)
  const filterVdom = (list: string[]) => (hideRootVdom ? list.filter((key) => key !== 'vdom') : list)
  if (vendor === 'palo_alto' && PANOS_COLUMNS[subsection]) return filterVdom(columns.filter((key) => PANOS_COLUMNS[subsection].includes(key)))
  if (subsection === 'interface_topology') return filterVdom(columns.filter((key) => INTERFACE_DEFAULT_COLUMNS.has(key)))
  const preferred = vendor === 'fortigate' ? FORTIGATE_COLUMNS[subsection]
    : vendor === 'cisco_ftd' ? CISCO_FTD_COLUMNS[subsection]
      : vendor === 'checkpoint' ? CHECKPOINT_COLUMNS[subsection]
        : undefined
  const selected = preferred ? columns.filter((key) => preferred.includes(key)) : []
  return filterVdom(selected.length ? selected : columns.slice(0, 8))
}
export function cellSummary(value: unknown): string {
  if (value == null) return '—'
  if (typeof value !== 'object') return compactValue(value)
  if (Array.isArray(value)) {
    const defined: unknown[] = []
    for (const item of value) {
      if (item !== undefined) defined.push(item)
    }
    if (!defined.length) return '(empty list)'
    const shown = defined.slice(0, 2).map((item) => {
      if (item !== null && typeof item === 'object') return compactValue(safeValue(item))
      return cellSummary(item)
    })
    return `${shown.join(', ')}${defined.length > 2 ? ` +${defined.length - 2} more` : ''}`
  }
  return compactValue(safeValue(value))
}
export function cellTooltip(value: unknown, summaryText: string): string {
  if (value == null) return 'Not reported in source configuration. No default is inferred. Open drawer for full record.'
  if (summaryText === '—' && typeof value === 'object') return 'Empty object (0 reported fields).'
  if (Array.isArray(value) && value.length > 2) {
    const defined = value.filter((item) => item !== undefined)
    if (defined.length > 2) {
      const limit = 25
      const shown = defined.slice(0, limit).map((item) => (item !== null && typeof item === 'object' ? compactValue(safeValue(item)) : cellSummary(item)))
      return `${shown.join(', ')}${defined.length > limit ? ` (+${defined.length - limit} more — open Details)` : ''}`
    }
  }
  return summaryText
}
const FORTIGATE_DETAILS: Record<string, Array<[string, string[]]>> = {
  policies: [
    ['Source', ['source_interfaces', 'source_addresses', 'source_addresses_ipv6', 'source_address_negate_ipv6']],
    ['Destination', ['destination_interfaces', 'destination_addresses', 'destination_addresses_ipv6', 'destination_address_negate_ipv6']],
    ['Services and schedule', ['services', 'schedule']],
    ['Authentication', ['groups', 'users']],
    ['Inspection', ['utm_status', 'inspection_mode', 'profile_type', 'profile_group', 'av_profile', 'ips_sensor', 'webfilter_profile', 'dnsfilter_profile', 'application_list', 'ssl_ssh_profile']],
    ['Logging', ['logtraffic', 'comments']],
    ['Reported action/settings', ['action', 'status', 'nat', 'per_ip_shaper', 'profile_protocol_options']],
  ],
  interfaces: [
    ['Addressing', ['ip', 'secondary_ips', 'management_ip', 'dhcp_relay_ip', 'dhcp_renew_time', 'defaultgw']],
    ['Topology', ['kind', 'type', 'parent', 'members', 'aggregate', 'physical_interfaces', 'topology_path', 'lacp_mode', 'lacp_speed', 'aggregate_type', 'min_links']],
    ['Routing & Link', ['mtu', 'tcp_mss', 'distance', 'priority', 'ha_priority', 'weight', 'snmp_index', 'link_up_delay', 'link_down_delay', 'vrf', 'vlanid']],
    ['Reported settings', ['role', 'status', 'allowaccess', 'mode', 'alias', 'description', 'review']],
  ],
  administrators: [
    ['Identity & Access', ['name', 'vdom', 'accprofile', 'accprofile_override', 'vdoms', 'trusthosts', 'ip6_trusthosts', 'schedule']],
    ['Authentication', ['remote_auth', 'remote_group', 'peer_auth', 'peer_group', 'two_factor', 'two_factor_authentication', 'two_factor_notification', 'fortitoken', 'email_to', 'sms_phone', 'sms_server', 'sms_custom_server', 'ssh_certificate', 'guest_auth', 'guest_usergroups', 'ssh_key_configured', 'password_configured']],
    ['Reported settings', ['comments', 'review']],
  ],
  interface_topology: [['Addressing', ['ip']], ['Derived topology', ['kind', 'type', 'parent', 'members', 'aggregate', 'physical_interfaces', 'topology_path']], ['Reported settings', ['role', 'status', 'review']]],
  addresses: [['Address definition', ['type', 'value', 'address_family', 'associated_interface']], ['Reported settings', ['comment', 'review']]],
  address_groups: [['Membership', ['members', 'exclude_members', 'address_family']], ['Reported settings', ['comment', 'review']]],
  service_groups: [['Membership', ['members']], ['Reported settings', ['generated', 'comment', 'review']]],
  services: [['Protocol and ports', ['protocol', 'protocol_number', 'port', 'source_port', 'icmp_code', 'icmp_type']], ['Reported settings', ['generated', 'comment', 'review']]],
  routes: [['Routing', ['address_family', 'destination', 'destination_address', 'gateway', 'device', 'distance', 'priority']], ['Reported settings', ['status', 'review']]],
  nat: [['Translation', ['translation_type', 'egress_interfaces', 'pool_names', 'translated_addresses']], ['Reported settings', ['review']]],
  vpn_tunnels: [['Endpoints', ['interface', 'remote_gateway', 'physical_interfaces', 'topology_path', 'aggregate']], ['Reported protection', ['ike_version', 'proposal', 'type', 'review']]],
  vpn_phase2: [['Selectors', ['phase1', 'source_range', 'source_range6', 'destination_range', 'destination_range6']], ['Reported protection', ['proposal', 'pfs', 'dh_groups', 'review']]],
  wireless_wtps: [
    ['Identity & Profile', ['wtp_id', 'name', 'vdom', 'admin', 'wtp_profile', 'wtp_mode', 'location', 'comment']],
    ['Overrides & Hardware', ['wan_port_mode', 'override_wan_port_mode', 'led_state', 'override_led_state', 'allowaccess', 'override_allowaccess', 'image_download', 'mesh_bridge_enable', 'login_passwd_configured']],
  ],
  wireless_vaps: [
    ['SSID & Forwarding', ['name', 'ssid', 'vdom', 'status', 'broadcast_ssid', 'local_bridging', 'local_standalone', 'local_standalone_nat', 'vlanid', 'schedule']],
    ['Security & Auth', ['security', 'encrypt', 'auth', 'passphrase_configured', 'radius_server', 'radius_mac_auth', 'radius_mac_auth_server', 'usergroup', 'selected_usergroups', 'portal_type', 'pmf']],
    ['Clients & Radio', ['max_clients', 'max_clients_ap', 'intra_vap_privacy', 'dynamic_vlan', 'vlan_pooling', 'mpsk', 'mpsk_profile', 'quarantine']],
  ],
  wtp_profiles: [
    ['Profile & Platform', ['name', 'vdom', 'platform', 'platform_config', 'ap_country', 'comment']],
    ['Radio & Tunneling', ['dtls_policy', 'max_clients', 'handoff_roaming', 'handoff_rssi', 'handoff_sta_thresh', 'split_tunneling_acl_path', 'split_tunneling_acl_local_ap_subnet', 'allowaccess', 'led_state', 'poe_mode', 'wan_port_mode', 'lldp', 'login_passwd_configured']],
  ],
  wids_profiles: [
    ['WIDS Detection', ['name', 'vdom', 'ap_scan', 'ap_scan_passive', 'sensor_mode', 'rogue_scan', 'wireless_bridge', 'comment']],
    ['Flood & Attack Thresholds', ['deauth_broadcast', 'null_ssid_probe_resp', 'long_duration_attack', 'invalid_mac_oui', 'weak_wep_iv', 'auth_frame_flood', 'assoc_frame_flood', 'reassoc_flood', 'probe_flood', 'disassoc_flood', 'deauth_flood', 'asleap_attack']],
  ],
  managed_switches: [
    ['Switch Identity', ['switch_id', 'name', 'vdom', 'switch_group', 'status', 'platform', 'sn', 'firmware_provision_version', 'version', 'switch_profile', 'description']],
    ['Uplink & Ports', ['directly_connected', 'fsw_wan1_peer', 'fsw_wan1_admin', 'fsw_wan2_peer', 'fsw_wan2_admin', 'poe_detection_type', 'max_allowed_trunk_members', 'owner_vdom', 'ports']],
  ],
  switch_port_policies: [
    ['Authentication & VLAN', ['name', 'vdom', 'user_group', 'guest_vlan', 'guest_auth_delay', 'mac_auth_bypass', 'eap_passthru', 'radius_timeout_overwrite']],
    ['Link & Policies', ['fortilink', 'qos_policy', 'vlan_policy', 'bounce_port_link', 'description']],
  ],
  nac_policies: [
    ['Match Criteria', ['name', 'vdom', 'source_path', 'category', 'hw_vendor', 'hw_version', 'mac', 'os', 'family', 'host', 'firewall_address', 'user', 'user_group', 'ems_tag', 'fortivoice_tag']],
    ['Action & Switch Binding', ['status', 'assign_vlan', 'matched_devices', 'switch_fortilink', 'switch_group', 'switch_mac_policy', 'ssid_policy', 'mode', 'onboarding_vlan', 'auto_auth', 'bounce_nac_port', 'description']],
  ],
}
export function detailGroups(row: ReportRow, subsection = '', vendor = '') {
  const definitions: Array<[string, string[]]> = [
    ['Identity', ['name', 'policy_id', 'rule_id', 'rule_uuid', 'rule_order', 'source_order', 'source_id', 'route_id', 'policy_name', 'display_name', 'object_name', 'source_name', 'vdom', 'scope', 'Source section']],
    ...(vendor === 'cisco_ftd' ? [['Source scope', ['source_context', 'domain_id', 'device_id', 'device_name',
      'virtual_router_id', 'virtual_router_name', 'parent_policy_id', 'parent_policy_name']]] as Array<[string, string[]]> : []),
    ...(vendor === 'fortigate' && FORTIGATE_DETAILS[subsection] || [['Reported fields', defaultColumns([row], subsection, vendor)]] as Array<[string, string[]]>),
    ['Additional fields', Object.keys(row)],
  ]
  const used = new Set<string>()
  const empty: Array<[string, unknown]> = []
  const groups = definitions.map(([title, keys]) => ({
    title, fields: keys.flatMap((key): Array<[string, unknown]> => {
      if (used.has(key) || !Object.hasOwn(row, key) || sensitiveKey(key, row[key]) || (vendor === 'palo_alto' && key === 'policy_id')) return []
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

export function activeSubsection(subsections: Array<{ key: string; rows: ReportRow[] }>, requested: string) {
  return subsections.find((item) => item.key === requested) ?? subsections.find((item) => item.rows.length > 0) ?? subsections[0]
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

export type SystemOverviewItem = {
  label: string
  value: string | null
  detail?: string | null
}

export type HeroBadgeItem = {
  id?: string
  text: string
  variant: 'allow' | 'warn' | 'deny' | 'info' | 'muted'
  targetSection?: 'Security Audit'
}

export type HaOverviewInfo = {
  enabled: boolean
  title: string
  subtitle: string
  badgeText: string
  badgeVariant: 'allow' | 'info' | 'muted'
  items: SystemOverviewItem[]
}

export type ApplianceHeroInfo = {
  eyebrow: string
  title: string
  subtitle: string
  badges: HeroBadgeItem[]
}

function nonEmptyText(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const trimmed = value.trim()
  return trimmed || null
}

function firstText(...candidates: unknown[]): string | null {
  for (const candidate of candidates) {
    const text = nonEmptyText(candidate)
    if (text) return text
  }
  return null
}

function isUnsetAddress(value: string): boolean {
  return value === '0.0.0.0' || value === '0.0.0.0 0.0.0.0' || value === '0.0.0.0/0'
}

function formatIpMask(raw: unknown): string | null {
  if (Array.isArray(raw)) {
    for (const item of raw) {
      const formatted = formatIpMask(item)
      if (formatted) return formatted
    }
    return null
  }
  const text = nonEmptyText(raw)
  if (!text || isUnsetAddress(text)) return null
  const matches = [...text.matchAll(/\b(\d{1,3}(?:\.\d{1,3}){3})(?:\s+(\d{1,3}(?:\.\d{1,3}){3})|(\/\d{1,2}))?\b/g)]
  if (matches.length) {
    const cleaned: string[] = []
    for (const match of matches) {
      const [, addr, mask, cidr] = match
      const formatted = mask ? `${addr}/${mask}` : cidr ? `${addr}${cidr}` : addr
      if (!isUnsetAddress(formatted) && !cleaned.includes(formatted)) {
        cleaned.push(formatted)
      }
    }
    if (cleaned.length) return cleaned.join(', ')
    return null
  }
  if (/^\S+\s+\S+$/.test(text)) return text.replace(/\s+/, '/')
  return text
}

function isInactiveInterface(row: ReportRow): boolean {
  const status = String(row.status ?? '').trim().toLowerCase()
  return row.status === false || status === 'down' || status === 'disable' || status === 'disabled' || status === 'inactive' || status === 'shutdown'
}

function extractSystemWan(sections: ReportRow): SystemOverviewItem {
  const interfaces = asRows(sections.interfaces)
  const candidates = interfaces.length ? interfaces : asRows(sections.interface_topology)
  const byRole = candidates.filter((row) => String(row.role ?? '').trim().toLowerCase() === 'wan')
  const wanRows = byRole.length ? byRole : candidates.filter((row) => {
    const name = String(row.name ?? row.display_name ?? '').trim().toLowerCase()
    const zones = Array.isArray(row.zone) ? row.zone.map((item) => String(item).trim().toLowerCase()) : []
    return /^wan\d*$/.test(name) || name === 'outside' || zones.some((z) => z === 'wan' || z === 'untrust' || z === 'outside')
  })
  const withIp = wanRows
    .map((row) => ({ name: nonEmptyText(row.name ?? row.display_name), ip: formatIpMask(row.ip), inactive: isInactiveInterface(row) }))
    .filter((item): item is { name: string | null; ip: string; inactive: boolean } => item.ip !== null)
    .sort((a, b) => Number(a.inactive) - Number(b.inactive))

  if (withIp.length) {
    const primaryLabel = withIp[0].name ? `${withIp[0].name}: ${withIp[0].ip}` : withIp[0].ip
    const extras = withIp.slice(1, 3).map((item) => (item.name ? `${item.name}: ${item.ip}` : item.ip))
    const extraDetail = withIp.length > 3 ? `${extras.join(', ')} +${withIp.length - 3} more` : extras.join(', ') || null
    return {
      label: 'WAN IP / Netmask',
      value: withIp[0].ip,
      detail: extraDetail ?? (withIp[0].name && primaryLabel !== withIp[0].ip ? `Interface: ${withIp[0].name}` : null),
    }
  }

  const sysSettings = asRows(sections.system_settings).find((row) => nonEmptyText(row.ip_address))
  if (sysSettings) {
    const ip = nonEmptyText(sysSettings.ip_address)!
    const mask = nonEmptyText(sysSettings.netmask)
    return { label: 'Mgmt IP / Netmask', value: mask ? `${ip}/${mask}` : ip }
  }
  return { label: 'WAN IP / Netmask', value: null }
}

function extractSystemDns(data: ReportRow, sections: ReportRow): SystemOverviewItem {
  for (const row of asRows(sections.system_dns)) {
    const primary = nonEmptyText(row.primary)
    const secondary = nonEmptyText(row.secondary)
    const cleanPrimary = primary && !isUnsetAddress(primary) ? primary : null
    const cleanSecondary = secondary && !isUnsetAddress(secondary) ? secondary : null
    if (cleanPrimary || cleanSecondary) {
      return {
        label: 'Primary DNS',
        value: cleanPrimary,
        detail: cleanSecondary ? `Secondary: ${cleanSecondary}` : null,
      }
    }
  }
  for (const row of asRows(sections.system_settings)) {
    const dns = asRecord(row.dns_setting)
    const servers = asRecord(dns.servers)
    const primary = firstText(servers.primary, dns.primary)
    const secondary = firstText(servers.secondary, dns.secondary)
    if (primary || secondary) {
      return {
        label: 'Primary DNS',
        value: primary,
        detail: secondary ? `Secondary: ${secondary}` : null,
      }
    }
  }
  const asaDns = asRecord(asRecord(asRecord(data.source).management).dns)
  const asaPrimary = firstText(asaDns.primary, Array.isArray(asaDns.name_servers) ? asaDns.name_servers[0] : null)
  const asaSecondary = firstText(asaDns.secondary, Array.isArray(asaDns.name_servers) ? asaDns.name_servers[1] : null)
  if (asaPrimary || asaSecondary) {
    return {
      label: 'Primary DNS',
      value: asaPrimary,
      detail: asaSecondary ? `Secondary: ${asaSecondary}` : null,
    }
  }
  return { label: 'Primary DNS', value: null }
}

export function isLifecycleCardData(value: unknown): value is import('../source/types').LifecycleCardData {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
  const candidate = value as Partial<import('../source/types').LifecycleCardData>
  return (
    typeof candidate.id === 'string'
    && typeof candidate.title === 'string'
    && typeof candidate.subtitle === 'string'
    && typeof candidate.badge === 'object'
    && candidate.badge !== null
    && typeof candidate.badge.text === 'string'
    && typeof candidate.badge.variant === 'string'
    && Array.isArray(candidate.rows)
  )
}

export function csvEscape(val: unknown): string {
  const s = val == null ? '' : typeof val === 'object' ? cellSummary(val) : String(val)
  if (/[",\n\r]/.test(s)) {
    return '"' + s.replace(/"/g, '""') + '"'
  }
  return s
}

export function downloadCsvRows(
  columns: string[],
  rows: ReportRow[],
  filename: string,
  headerLookup: (col: string) => string = fieldLabel,
) {
  if (typeof document === 'undefined' || typeof Blob === 'undefined') return
  const lines = [columns.map((c) => csvEscape(headerLookup(c))).join(',')]
  for (const r of rows) {
    lines.push(columns.map((c) => csvEscape(r[c])).join(','))
  }
  const blob = new Blob([lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename || 'export.csv'
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function systemOverviewItems(data: ReportRow): SystemOverviewItem[] {
  const summary = asRecord(data.summary)
  const sections = asRecord(data.sections)
  const summaryMeta = asRecord(summary.source_metadata)
  const rootMeta = asRecord(data.source_metadata)
  const source = asRecord(data.source)
  const asaSystem = asRecord(asRecord(source.management).system)
  const systemGlobal = asRows(sections.system_global)
  const systemSettings = asRows(sections.system_settings)
  const scopes = Array.isArray(data.scopes) ? data.scopes.map((item) => asRecord(item)) : []

  const hostname = firstText(
    data.hostname,
    summary.hostname,
    summaryMeta.hostname,
    rootMeta.hostname,
    rootMeta.device_name,
    ...systemGlobal.map((row) => row.hostname),
    ...systemSettings.map((row) => row.hostname),
    source.hostname,
    asaSystem.hostname,
  )

  const serialNumber = firstText(
    summaryMeta.serial_number,
    rootMeta.serial_number,
    rootMeta.serial,
    ...systemSettings.map((row) => row.device_serial),
    ...scopes.map((row) => row.device_serial),
  )

  const firmwareVersion = firstText(
    summaryMeta.fortios_version,
    data.source_version,
    summary.source_version,
    source.version,
    rootMeta.version,
    rootMeta.api_version,
    asaSystem.version,
  )

  return [
    { label: 'Hostname', value: hostname },
    extractSystemWan(sections),
    extractSystemDns(data, sections),
    { label: 'Serial Number', value: serialNumber },
    { label: 'Firmware Version', value: firmwareVersion },
  ]
}

function extractFortiGateMgmtIp(sections: ReportRow): SystemOverviewItem {
  const interfaces = asRows(sections.interfaces)
  const activeInterfaces = interfaces.filter((row) => !isInactiveInterface(row))

  // 1. HA dedicated management reservation
  const ha = asRows(sections.ha_config)[0]
  if (ha && String(ha.ha_mgmt_status ?? '').trim().toLowerCase() === 'enable' && Array.isArray(ha.ha_mgmt_interfaces)) {
    const haIfNames = new Set(
      ha.ha_mgmt_interfaces
        .map((entry) => nonEmptyText(asRecord(entry).interface))
        .filter((name): name is string => Boolean(name)),
    )
    const haIps: string[] = []
    const matchedNames: string[] = []
    for (const row of activeInterfaces) {
      const name = nonEmptyText(row.name)
      const ip = formatIpMask(row.ip)
      if (name && haIfNames.has(name) && ip) {
        haIps.push(ip)
        matchedNames.push(name)
      }
    }
    if (haIps.length) {
      return {
        label: 'Management IP',
        value: haIps.join(', '),
        detail: `HA Mgmt (${matchedNames.join(', ')})`,
      }
    }
  }

  // 2. Interface explicitly marked `set dedicated-to management`
  for (const row of activeInterfaces) {
    if (String(row.dedicated_to ?? '').trim().toLowerCase() === 'management') {
      const ip = formatIpMask(row.ip)
      if (ip) {
        return {
          label: 'Management IP',
          value: ip,
          detail: nonEmptyText(row.name) ? `Dedicated (${row.name})` : null,
        }
      }
    }
  }

  // 3. Interface with role=mgmt or name=mgmt*
  const mgmtRows = interfaces.filter((row) => {
    const role = String(row.role ?? '').trim().toLowerCase()
    const name = String(row.name ?? '').trim().toLowerCase()
    return role === 'mgmt' || name === 'mgmt' || name.startsWith('mgmt')
  })
  const orderedMgmt = [...mgmtRows.filter((row) => !isInactiveInterface(row)), ...mgmtRows.filter((row) => isInactiveInterface(row))]
  for (const row of orderedMgmt) {
    const ip = formatIpMask(row.ip)
    if (ip) {
      return {
        label: 'Management IP',
        value: ip,
        detail: nonEmptyText(row.name) ? `Interface: ${row.name}` : null,
      }
    }
  }

  // 4. system.global management_ip fallback
  const sysGlobal = asRows(sections.system_global)[0]
  if (sysGlobal && nonEmptyText(sysGlobal.management_ip)) {
    return { label: 'Management IP', value: nonEmptyText(sysGlobal.management_ip) }
  }
  return { label: 'Management IP', value: null }
}

function firstStringFromRecord(rec: ReportRow, ...keys: string[]): string | null {
  for (const key of keys) {
    const val = rec[key]
    if (typeof val === 'string' && val.trim()) return val.trim()
    if (typeof val === 'number') return String(val)
  }
  return null
}

export function haOverviewInfo(data: ReportRow): HaOverviewInfo | null {
  const vendor = String(data.vendor ?? '').toLowerCase()
  const sections = asRecord(data.sections)

  if (vendor === 'fortigate') {
    const ha = asRows(sections.ha_config)[0]
    const mode = ha ? firstStringFromRecord(ha, 'mode') : null
    const enabled = Boolean(ha && mode && mode.toLowerCase() !== 'standalone')
    if (!enabled || !ha) {
      return {
        enabled: false,
        title: 'Standalone Mode',
        subtitle: 'High Availability is not enabled in this FortiOS configuration.',
        badgeText: 'Not Enabled',
        badgeVariant: 'muted',
        items: [],
      }
    }
    const groupName = firstStringFromRecord(ha, 'group_name') ?? '—'
    const hb = firstStringFromRecord(ha, 'hbdev')
      || (Array.isArray(ha.monitor) && ha.monitor.length ? ha.monitor.map(String).join(', ') : null)
      || '—'
    return {
      enabled: true,
      title: `${mode} Cluster`,
      subtitle: `Group: ${groupName}`,
      badgeText: 'HA Enabled',
      badgeVariant: 'allow',
      items: [
        { label: 'Mode', value: mode },
        { label: 'Group Name', value: groupName },
        { label: 'Priority', value: firstStringFromRecord(ha, 'priority') ?? '—' },
        { label: 'Session Pickup', value: firstStringFromRecord(ha, 'session_pickup') ?? 'disable' },
        { label: 'Heartbeat Interfaces', value: hb },
      ],
    }
  }

  if (vendor === 'palo_alto') {
    const ha = asRows(sections.ha_configs)[0]
    const enabledFlag = ha ? String(ha.enabled ?? '').trim().toLowerCase() : ''
    const enabled = enabledFlag === 'yes' || enabledFlag === 'true' || enabledFlag === 'enable' || enabledFlag === '1'
    if (!enabled || !ha) {
      return {
        enabled: false,
        title: 'Standalone Mode',
        subtitle: 'High Availability is not enabled in this PAN-OS configuration.',
        badgeText: 'Not Enabled',
        badgeVariant: 'muted',
        items: [],
      }
    }
    const groupObj = asRecord(ha.group)
    const groupModeObj = asRecord(groupObj.mode)
    const topModeObj = asRecord(ha.mode)
    const modeObj = Object.keys(groupModeObj).length ? groupModeObj : topModeObj
    const modeKey = Object.keys(modeObj)[0] ?? 'active-passive'
    const modeLabel = modeKey === 'active-active' ? 'Active-Active' : 'Active-Passive'
    const groupId = firstStringFromRecord(groupObj, 'group-id', 'group_id') ?? '—'
    const peerIp = firstStringFromRecord(groupObj, 'peer-ip', 'peer_ip') ?? '—'
    const ifaceObj = asRecord(ha.interface)
    const ha1Obj = asRecord(ifaceObj.ha1)
    const ha1Port = firstStringFromRecord(ha1Obj, 'port') ?? '—'
    const ha1Ip = firstStringFromRecord(ha1Obj, 'ip-address', 'ip_address') ?? '—'
    const ha2Obj = asRecord(ifaceObj.ha2)
    const ha2Ip = firstStringFromRecord(ha2Obj, 'ip-address', 'ip_address')
    const items: SystemOverviewItem[] = [
      { label: 'Local State', value: modeKey === 'active-active' ? 'Active-Primary' : 'Active' },
      { label: 'Peer IP', value: peerIp },
      { label: 'HA1 Interface', value: ha1Port },
      { label: 'HA1 IP', value: ha1Ip },
    ]
    if (ha2Ip) {
      items.push({ label: 'HA2 IP', value: ha2Ip })
    }
    return {
      enabled: true,
      title: `${modeLabel} Cluster`,
      subtitle: `Group ID: ${groupId}`,
      badgeText: 'HA Enabled',
      badgeVariant: modeKey === 'active-active' ? 'info' : 'allow',
      items,
    }
  }

  return null
}

export function extendedSystemOverviewItems(
  data: ReportRow,
  audit?: import('../source/types').SecurityAuditResponse | null,
  lifecycle?: import('../source/types').LifecycleCardData | null,
): SystemOverviewItem[] {
  const vendor = String(data.vendor ?? '').toLowerCase()
  const base = systemOverviewItems(data)
  if (vendor !== 'fortigate' && vendor !== 'palo_alto') {
    return base
  }

  const summary = asRecord(data.summary)
  const sections = asRecord(data.sections)
  const summaryMeta = asRecord(summary.source_metadata)

  if (vendor === 'fortigate') {
    const sysGlobal = asRows(sections.system_global)[0] ?? {}
    const modelFromLifecycle = lifecycle?.rows.find((row) => row.label === 'Hardware Model')?.value
    const model = firstText(modelFromLifecycle, summaryMeta.hardware_model)
    const httpPort = firstStringFromRecord(sysGlobal, 'admin_port') ?? '80'
    const httpsPort = firstStringFromRecord(sysGlobal, 'admin_sport') ?? '443'
    const sshPort = firstStringFromRecord(sysGlobal, 'admin_ssh_port') ?? '22'
    const hasGlobal = asRows(sections.system_global).length > 0

    return [
      base[0], // Hostname
      { label: 'Model', value: model && model !== 'Unknown' ? model : null },
      extractFortiGateMgmtIp(sections),
      base[1], // WAN IP / Netmask
      {
        label: 'Admin Ports',
        value: hasGlobal ? `HTTPS ${httpsPort} · SSH ${sshPort}` : null,
        detail: hasGlobal ? `HTTP ${httpPort}` : null,
      },
      base[2], // Primary DNS
      base[3], // Serial Number
      base[4], // Firmware Version
      {
        label: 'Internet Connectivity',
        value: audit?.posture?.internet ?? null,
        detail: audit?.posture?.internet_sub || null,
      },
      {
        label: 'Local Hard Disk',
        value: audit?.posture?.disk ?? null,
        detail: audit?.posture?.disk_sub || null,
      },
    ]
  }

  // Palo Alto PAN-OS
  const sysSettings = asRows(sections.system_settings)[0] ?? {}
  const mgmtIp = nonEmptyText(sysSettings.ip_address)
  const netmask = nonEmptyText(sysSettings.netmask)
  const routeNode = asRecord(sysSettings.route)
  const routeEntry = Array.isArray(routeNode.entry) ? asRecord(routeNode.entry[0]) : asRecord(routeNode.entry)
  const routeNexthop = asRecord(routeEntry.nexthop)
  const defaultGw = firstText(
    nonEmptyText(sysSettings.default_gateway) !== '-' ? sysSettings.default_gateway : null,
    routeNexthop['ip-address'],
    routeNexthop.ip_address,
  )
  const ipv6Addr = nonEmptyText(sysSettings.ipv6_address)
  const ipv6Gw = nonEmptyText(sysSettings.ipv6_default_gateway)
  const timezone = nonEmptyText(sysSettings.timezone)
  const swVersion = firstText(data.detail_version, data.source_version, summary.source_version)

  const deviceSetup = asRows(sections.device_setup_settings)[0] ?? {}
  const advNode = asRecord(deviceSetup.advanced_routing)
  const advRouting = firstText(sysSettings.advanced_routing, advNode.enable)
  const mgmtSetup = asRecord(deviceSetup.management)
  const dupMac = nonEmptyText(mgmtSetup['enable-duplicate-mac-detect'] ?? mgmtSetup.enable_duplicate_mac_detect)

  const items: SystemOverviewItem[] = [
    base[0], // Hostname
    { label: 'Management IP', value: mgmtIp, detail: netmask ? `Netmask: ${netmask}` : null },
    { label: 'Default Gateway', value: defaultGw },
    { label: 'IPv6 Address', value: ipv6Addr, detail: ipv6Gw ? `Default GW: ${ipv6Gw}` : null },
    { label: 'Software Version', value: swVersion },
    { label: 'Timezone', value: timezone },
    base[2], // Primary DNS
    base[3], // Serial Number
    {
      label: 'Internet Connectivity',
      value: audit?.posture?.internet ?? null,
      detail: audit?.posture?.internet_sub || null,
    },
    {
      label: 'Local Hard Disk',
      value: audit?.posture?.disk ?? null,
      detail: audit?.posture?.disk_sub || null,
    },
  ]
  if (advRouting) {
    const isOn = advRouting.toLowerCase() === 'on' || advRouting.toLowerCase() === 'yes'
    items.push({ label: 'Advanced Routing', value: isOn ? 'On' : 'Off' })
  }
  if (dupMac) {
    const enabled = dupMac.toLowerCase() === 'yes'
    items.push({ label: 'Duplicate IP Detect', value: enabled ? 'Enable' : 'Disable' })
  }
  return items
}

export function applianceHeroInfo(
  data: ReportRow,
  vendorDisplayName: string,
  lifecycle?: import('../source/types').LifecycleCardData | null,
  audit?: import('../source/types').SecurityAuditResponse | null,
): ApplianceHeroInfo {
  const vendor = String(data.vendor ?? '').toLowerCase()
  const summary = asRecord(data.summary)
  const sections = asRecord(data.sections)
  const summaryMeta = asRecord(summary.source_metadata)
  const base = systemOverviewItems(data)
  const hostname = base[0]?.value ?? 'Unknown'
  const serial = base[3]?.value
  const firmware = base[4]?.value

  const eyebrow = vendor === 'fortigate'
    ? 'FortiGate Appliance'
    : vendor === 'palo_alto'
      ? 'PAN-OS Appliance'
      : `${vendorDisplayName} Configuration`

  let subtitle = vendorDisplayName
  if (vendor === 'fortigate') {
    const model = firstText(
      lifecycle?.rows.find((row) => row.label === 'Hardware Model')?.value,
      summaryMeta.hardware_model,
    )
    const parts = [
      model && model !== 'Unknown' ? model : null,
      firmware ? `Firmware ${firmware}` : null,
      serial ? `S/N ${serial}` : null,
    ].filter(Boolean)
    if (parts.length) subtitle = parts.join(' · ')
  } else if (vendor === 'palo_alto') {
    const sysSettings = asRows(sections.system_settings)[0] ?? {}
    const swVersion = firstText(data.detail_version, data.source_version, summary.source_version)
    const timezone = nonEmptyText(sysSettings.timezone)
    const parts = [
      swVersion ? `PAN-OS ${swVersion}` : null,
      timezone,
      serial ? `S/N ${serial}` : null,
    ].filter(Boolean)
    if (parts.length) subtitle = parts.join(' · ')
  } else {
    const parts = [firmware ? `Version ${firmware}` : null, serial ? `S/N ${serial}` : null].filter(Boolean)
    if (parts.length) subtitle = parts.join(' · ')
  }

  const badges: HeroBadgeItem[] = []
  if (lifecycle?.badge && (lifecycle.badge.variant === 'deny' || lifecycle.badge.variant === 'warn')) {
    badges.push({
      text: lifecycle.badge.text,
      variant: lifecycle.badge.variant,
    })
  }
  if (audit) {
    if (audit.exposure.length > 0) {
      const expCrit = audit.exposure.filter((item) => item.severity === 'critical').length
      badges.push({
        text: `Public Mgmt Exposed (${audit.exposure.length})`,
        variant: expCrit > 0 ? 'deny' : 'warn',
      })
    }
    const actionable = audit.quick_audit.high_count + audit.quick_audit.med_count
    if (actionable > 0) {
      badges.push({
        text: `Audit: ${actionable} Findings`,
        variant: audit.quick_audit.high_count > 0 ? 'deny' : 'warn',
        targetSection: 'Security Audit',
      })
    }
    if (audit.certificate_summary.expired > 0) {
      badges.push({
        text: `Expired Certs (${audit.certificate_summary.expired})`,
        variant: 'deny',
        targetSection: 'Security Audit',
      })
    } else if (audit.certificate_summary.expiring_soon > 0) {
      badges.push({
        text: `Certs Expiring Soon (${audit.certificate_summary.expiring_soon})`,
        variant: 'warn',
        targetSection: 'Security Audit',
      })
    }
  }

  return { eyebrow, title: hostname, subtitle, badges }
}

const FORTIOS_TIMEZONES: Record<string, string> = {
  '55': '(GMT+8:00) Beijing, Hong Kong, Urumqi',
  '56': '(GMT+8:00) Irkutsk, Ulaan Bataar',
  '57': '(GMT+8:00) Kuala Lumpur, Singapore',
  '58': '(GMT+8:00) Perth',
  '59': '(GMT+8:00) Taipei',
}

const SINGLETON_HIDDEN_KEYS = new Set([
  'Source section',
  'review',
  'explicit_fields',
  'unset_fields',
  'cli_vdom',
  'cli_scope',
])

function isEmptySingletonValue(value: unknown): boolean {
  if (value == null || value === '') return true
  if (Array.isArray(value)) return value.length === 0
  if (typeof value === 'object') return Object.keys(value).length === 0
  return false
}

function cleanSingletonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(cleanSingletonValue)
  }
  if (value !== null && typeof value === 'object') {
    const raw = value as Record<string, unknown>
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(raw)) {
      if (SINGLETON_HIDDEN_KEYS.has(k) || sensitiveKey(k, v)) continue
      if (k === 'additional_settings' && isEmptySingletonValue(v)) continue
      if ((k === '@attributes' || k === '@Attributes') && isPlainRecord(v)) {
        const attrs = cleanSingletonValue(v) as Record<string, unknown>
        for (const [ak, av] of Object.entries(attrs)) {
          if (!(ak in out) && !isEmptySingletonValue(av)) {
            out[ak] = av
          }
        }
        continue
      }
      out[k] = cleanSingletonValue(v)
    }
    const keys = Object.keys(out)
    if (keys.length === 1 && keys[0].toLowerCase() === 'entry') {
      return out[keys[0]]
    }
    return out
  }
  return value
}

export function formatSingletonFieldValue(key: string, value: unknown, vendor = ''): string {
  const cleaned = cleanSingletonValue(safeValue(value, key))
  if (cleaned == null || cleaned === '') return '—'
  if (Array.isArray(cleaned)) {
    if (!cleaned.length) return '—'
    return cleaned
      .map((item) => {
        if (item !== null && typeof item === 'object') {
          const entries = Object.entries(item as Record<string, unknown>).filter(([, v]) => !isEmptySingletonValue(v))
          if (!entries.length) return '—'
          const parts = entries
            .map(([k, v]) => {
              const formatted = formatSingletonFieldValue(k, v, vendor)
              return formatted === '—' ? null : `${fieldLabel(k)}: ${formatted}`
            })
            .filter(Boolean)
          return parts.length ? parts.join(' · ') : '—'
        }
        return String(item)
      })
      .join(', ')
  }
  if (typeof cleaned === 'object') {
    const entries = Object.entries(cleaned as Record<string, unknown>).filter(([, v]) => !isEmptySingletonValue(v))
    if (!entries.length) return '—'
    const parts = entries
      .map(([k, v]) => {
        const formatted = formatSingletonFieldValue(k, v, vendor)
        return formatted === '—' ? null : `${fieldLabel(k)}: ${formatted}`
      })
      .filter(Boolean)
    return parts.length ? parts.join(' · ') : '—'
  }
  const normalizedKey = key.toLowerCase()
  const str = String(cleaned).trim()
  if (vendor === 'fortigate') {
    if (normalizedKey === 'timezone') {
      const code = str.replace(/^0+(?=\d)/, '')
      const label = FORTIOS_TIMEZONES[code]
      if (label) return `${str} — ${label}`
    }
    if ((normalizedKey === 'admintimeout' || normalizedKey === 'syncinterval') && /^\d+$/.test(str)) {
      return `${str} min`
    }
    if (normalizedKey === 'admin_lockout_duration' && /^\d+$/.test(str)) {
      return `${str} s`
    }
  }
  return str
}

const SYSTEM_GLOBAL_GROUPS: Array<[string, string[]]> = [
  ['Identity & Locale', ['hostname', 'alias', 'timezone', 'vdom_mode', 'language', 'gui_theme', 'vdom', 'scope']],
  ['Admin Access & Timeouts', [
    'admintimeout', 'admin_port', 'admin_sport', 'admin_ssh_port', 'admin_ssh_grace_time',
    'admin_lockout_threshold', 'admin_lockout_duration', 'admin_password_policy',
    'admin_https_ssl_versions', 'admin_telnet_port', 'strong_crypto', 'gui_https_redirect',
  ]],
]

const SYSTEM_SETTINGS_GROUPS: Array<[string, string[]]> = [
  ['Device Identity', ['hostname', 'device', 'domain', 'timezone', 'name']],
  ['Management Network', ['type', 'ip_address', 'netmask', 'default_gateway', 'permitted_ip']],
  ['Updates & Services', ['update_server']],
  ['Login Banner', ['login_banner']],
]

const SINGLETON_METADATA_KEYS = new Set([
  'scope',
  'scope_name',
  'scope_type',
  'source_identity',
  'source_inventory_order',
  'source_path',
  'source_file',
  'source_line',
  'source_section',
])

const BOOLEAN_SINGLETON_VALUE = /^(yes|no|true|false|enable|disable|enabled|disabled|on|off)$/i

export type SingletonPropertyField = {
  key: string
  label: string
  value: string
  mono: boolean
  wide?: boolean
}

export type SingletonPropertyGroup = {
  title: string
  fields: SingletonPropertyField[]
  isBooleanGroup?: boolean
}

export type SingletonTableGroup = {
  key: string
  title: string
  columns: string[]
  rows: Array<Record<string, string>>
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function isObjectArray(value: unknown): value is Array<Record<string, unknown>> {
  return Array.isArray(value) && value.length > 0 && value.some(isPlainRecord)
}

function withBooleanGroupFlag(title: string, fields: SingletonPropertyField[]): SingletonPropertyGroup {
  const isBooleanGroup =
    fields.length >= 2 && fields.every((field) => BOOLEAN_SINGLETON_VALUE.test(field.value.trim()))
  return isBooleanGroup ? { title, fields, isBooleanGroup: true } : { title, fields }
}

export function singletonPropertyGroups(
  row: ReportRow,
  subsection = '',
  vendor = '',
): {
  groups: SingletonPropertyGroup[]
  tables: SingletonTableGroup[]
  metadataFields: SingletonPropertyField[]
  emptyFields: string[]
} {
  const safe = asRecord(safeValue(row))
  const allKeys = Object.keys(safe).filter(
    (key) => !SINGLETON_HIDDEN_KEYS.has(key) && !sensitiveKey(key, safe[key]),
  )
  const emptyFields: string[] = []
  const scalarKeys: string[] = []
  const metadataKeys: string[] = []
  const nestedObjectKeys: string[] = []
  const objectArrayKeys: string[] = []

  for (const key of allKeys) {
    const val = cleanSingletonValue(safe[key])
    if (key === 'additional_settings' && isEmptySingletonValue(val)) {
      continue
    }
    if (isEmptySingletonValue(val)) {
      emptyFields.push(key)
    } else if (isPlainRecord(val)) {
      const nestedEntries = Object.entries(val).filter(([, nestedVal]) => !isEmptySingletonValue(nestedVal))
      if (nestedEntries.length === 0) emptyFields.push(key)
      else nestedObjectKeys.push(key)
    } else if (isObjectArray(val)) {
      objectArrayKeys.push(key)
    } else if (SINGLETON_METADATA_KEYS.has(key.toLowerCase().replace(/[\s-]+/g, '_'))) {
      metadataKeys.push(key)
    } else {
      scalarKeys.push(key)
    }
  }

  const toItem = (key: string, val: unknown = safe[key]): SingletonPropertyField => {
    const value = formatSingletonFieldValue(key, val, vendor)
    return {
      key,
      label: fieldLabel(key),
      value,
      mono: isMonoColumn(key) || /^(timezone|admintimeout|admin_.*port|primary|secondary|server|source_ip|hostname|login_banner)$/i.test(key),
      wide: value.includes('\n') || value.length > 96,
    }
  }

  const metadataFields: SingletonPropertyField[] = metadataKeys.map((k) => toItem(k))

  const groups: SingletonPropertyGroup[] = []
  const tables: SingletonTableGroup[] = []
  const applyGroupedScalars = (groupDefs: Array<[string, string[]]>, fallbackTitle: string) => {
    const used = new Set<string>()
    const scalarSet = new Set(scalarKeys)
    const normalizedLookup = new Map<string, string>()
    for (const k of scalarKeys) {
      normalizedLookup.set(k.toLowerCase().replace(/[\s-]+/g, '_'), k)
    }
    for (const [title, keys] of groupDefs) {
      const matched = keys
        .map((k) => (scalarSet.has(k) ? k : normalizedLookup.get(k)))
        .filter((k): k is string => typeof k === 'string' && !used.has(k))
      matched.forEach((k) => used.add(k))
      if (matched.length) {
        groups.push(withBooleanGroupFlag(title, matched.map((k) => toItem(k))))
      }
    }
    const rest = scalarKeys.filter((k) => !used.has(k))
    if (rest.length) {
      groups.push(withBooleanGroupFlag(fallbackTitle, rest.map((k) => toItem(k))))
    }
  }

  if (subsection === 'system_global') {
    applyGroupedScalars(SYSTEM_GLOBAL_GROUPS, 'Logging & Management')
  } else if (subsection === 'system_settings') {
    applyGroupedScalars(SYSTEM_SETTINGS_GROUPS, 'Other System Settings')
  } else if (scalarKeys.length) {
    groups.push(
      withBooleanGroupFlag(
        fieldLabel(subsection) || 'Configuration',
        scalarKeys.map((k) => toItem(k)),
      ),
    )
  }

  for (const key of nestedObjectKeys) {
    const cleaned = cleanSingletonValue(safe[key]) as Record<string, unknown>
    const nonEmptyEntries = Object.entries(cleaned).filter(([, v]) => !isEmptySingletonValue(v))
    const fields: SingletonPropertyField[] = []
    for (const [k, v] of nonEmptyEntries) {
      const normSubKey = k.toLowerCase().replace(/[\s-]+/g, '_')
      if (normSubKey === 'device_telemetry' && isPlainRecord(v)) {
        const telemetryEntries = Object.entries(v).filter(([, tv]) => !isEmptySingletonValue(tv))
        if (telemetryEntries.length) {
          groups.push(withBooleanGroupFlag(fieldLabel(k), telemetryEntries.map(([tk, tv]) => toItem(tk, tv))))
          continue
        }
      }
      if (normSubKey === 'update_schedule' && isPlainRecord(v)) {
        const schedEntries = Object.entries(v).filter(([, sv]) => !isEmptySingletonValue(sv))
        if (schedEntries.length) {
          tables.push({
            key: `${key}.${k}`,
            title: fieldLabel(k),
            columns: ['component', 'configuration'],
            rows: schedEntries.map(([sk, sv]) => ({
              component: fieldLabel(sk),
              configuration: formatSingletonFieldValue(sk, sv, vendor),
            })),
          })
          continue
        }
      }
      if (isPlainRecord(v)) {
        const subEntries = Object.entries(v).filter(([, subVal]) => !isEmptySingletonValue(subVal))
        if (subEntries.length === 0) continue
        const allScalars = subEntries.every(([, subVal]) => !isPlainRecord(subVal) && !isObjectArray(subVal))
        if (allScalars) {
          for (const [subKey, subVal] of subEntries) {
            const item = toItem(subKey, subVal)
            fields.push({
              ...item,
              key: `${k}.${subKey}`,
              label: nonEmptyEntries.length === 1 ? item.label : `${fieldLabel(k)} · ${item.label}`,
            })
          }
          continue
        }
      }
      fields.push(toItem(k, v))
    }
    if (fields.length) {
      groups.push(withBooleanGroupFlag(fieldLabel(key), fields))
    }
  }
  for (const key of objectArrayKeys) {
    const items = (cleanSingletonValue(safe[key]) as unknown[])
      .filter(isPlainRecord)
    if (!items.length) continue
    const colOrder: string[] = []
    const colSeen = new Set<string>()
    for (const item of items) {
      for (const [col, val] of Object.entries(item)) {
        if (!colSeen.has(col) && !isEmptySingletonValue(val)) {
          colSeen.add(col)
          colOrder.push(col)
        }
      }
    }
    if (!colOrder.length) continue
    tables.push({
      key,
      title: `${fieldLabel(key)} (${items.length})`,
      columns: colOrder,
      rows: items.map((item) => {
        const formatted: Record<string, string> = {}
        for (const col of colOrder) {
          formatted[col] = formatSingletonFieldValue(col, item[col], vendor)
        }
        return formatted
      }),
    })
  }

  return { groups, tables, metadataFields, emptyFields }
}
