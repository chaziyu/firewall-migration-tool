import { COVERAGE_STATUS_LABELS, coverageStatusId, coverageStatusLabel, isCoverageSection } from '../reportFormatting.ts'
import { asRecord, hasInventoryContent, hasReportedValue, safeValue, type ReportRow } from '../reportFormatting.ts'
import { JUNIPER_SECTION_GROUPS } from '../schemas/juniper.ts'
import { ADDRESS_KIND_LABELS, addressKind } from '../objects/objectTypes.ts'
import { applicationIdentification } from './applicationPresentation.ts'

export const FORTIGATE_CORE_WIFI_SWITCH_TABS = [
  'wireless_wtps',
  'wireless_vaps',
  'wtp_profiles',
  'wids_profiles',
  'managed_switches',
  'managed_switch_ports',
  'managed_switch_relationships',
  'fortilink_settings',
  'switch_port_policies',
  'nac_policies',
] as const

const SECTION_KEYS: Record<string, string[]> = {
  'Policies & NAT': [
    'policies', 'security_policies', 'security_rules', 'default_security_rules',
    'nat', 'nat_rules', 'translations', 'central_snat', 'vips', 'vip_groups', 'ip_pools', 'dos_policies', 'dos_policy_anomalies', 'shaping_policies',
    'fortigate_auth_rules', 'auth_schemes', 'proxy_policies', 'auth_policies', 'local_in_policies', 'access_control_policies', 'access_rules',
    'https_inspection_rules', 'implied_rules', 'mobile_access_rules',
    'sdwan_rules', 'qos_rules', 'pbf_rules', 'decryption_rules',
    'tunnel_inspect_rules', 'app_override_rules', 'authentication_rules', 'dos_rules',
  ],
  Objects: [
    'addresses', 'addresses_ipv6', 'address_groups', 'proxy_addresses', 'address6_templates', 'wildcard_fqdns',
    'services', 'service_groups', 'service_categories', 'internet_service_names',
    'schedules', 'schedule_groups', 'time_ranges',
    'network_objects', 'network_groups', 'protocol_port_objects', 'generated_objects', 'url_objects', 'archived_object_evidence',
    'protocol_options', 'per_ip_shapers', 'traffic_shapers', 'virtual_servers', 'ldb_monitors',
    'applications', 'custom_applications', 'application_groups', 'application_filters', 'regions', 'external_lists', 'custom_url_categories',
    'data_patterns', 'custom_threats', 'tags', 'device_objects', 'hip_objects', 'hip_profiles',
    'session_ttl_ports', 'session_helpers', 'external_resources', 'firewall_regions', 'vendor_macs', 'sdn_proxies',
  ],
  'Interfaces & Network': [
    'interfaces', 'interface_topology', 'archived_interface_evidence', 'sdwan', 'system_netflow', 'system_ipam', 'interface_imports', 'zones', 'vlans', 'virtual_wires',
    'routes', 'static_routes', 'routing_instances', 'virtual_routers', 'logical_routers',
    'router_settings', 'router_bgp', 'router_ospf', 'router_ospf6', 'router_rip',
    'policy_routes', 'prefix_lists', 'route_maps', 'aspath_lists', 'community_lists', 'router_multicast', 'multicast_addresses', 'multicast_policies',
    'dhcp_servers', 'dhcp6_servers', 'fortiextenders', 'dns_proxies', 'management_profiles', 'qos_interfaces', 'qos_profiles',
    'zone_protection_profiles', 'monitor_profiles', 'lldp_profiles', 'bfd_profiles',
  ],
  'Security Profiles': [
    'security_profile_groups', 'profile_groups', 'vulnerability_profiles', 'ips_sensors', 'ips_settings',
    'antivirus_profiles', 'antivirus_settings', 'anti_spyware_profiles', 'webfilter_profiles', 'urlfilter_tables',
    'webfilter_local_categories', 'webfilter_local_ratings', 'webfilter_overrides', 'webfilter_search_engines',
    'dnsfilter_profiles', 'dns_domain_filter_tables', 'application_lists', 'ssl_ssh_profiles', 'dlp_profiles', 'dlp_dependencies',
    'file_filter_profiles', 'emailfilter_profiles', 'voip_profiles', 'waf_profiles', 'icap_profiles', 'virtual_patch_profiles',
    'url_filtering_profiles', 'wildfire_profiles', 'decryption_profiles', 'file_blocking_profiles',
    'data_filtering_profiles', 'dos_protection_profiles', 'inspection_policies', 'security_intelligence',
  ],
  VPN: [
    'vpn_inspector', 'vpn_tunnels', 'vpn_phase2', 'archived_vpn_evidence', 'policy_vpn_phase1', 'policy_vpn_phase2', 'ipsec_profiles',
    'ssl_vpn_settings', 'ssl_vpn_realms', 'ssl_vpn_bookmarks', 'ssl_vpn_portals',
    'ssl_vpn_clients', 'ssl_vpn_host_check_software',
    'ike_gateways', 'ike_crypto_profiles', 'ipsec_crypto_profiles', 'ipsec_tunnels', 'gre_tunnels',
    'globalprotect_portals', 'globalprotect_gateways', 'gp_clientless_apps', 'gp_clientless_app_groups', 'gp_mdms',
    'kmip_servers', 'system_ike',
  ],
  'Users & Auth': [
    'local_users', 'guest_users', 'local_user_groups', 'user_groups', 'remote_group_matches', 'dynamic_user_groups', 'group_mappings',
    'ldap_servers', 'radius_servers', 'tacacs_servers', 'fsso_servers', 'fsso_groups', 'fsso_pollings',
    'fortitokens', 'user_settings', 'password_policies',
    'radius_server_profiles', 'ldap_server_profiles', 'tacplus_server_profiles',
    'kerberos_server_profiles', 'saml_idp_server_profiles', 'mfa_server_profiles',
    'authentication_profiles', 'authentication_sequences', 'certificates', 'ssl_tls_service_profiles', 'ssh_local_cas', 'ssh_local_keys',
    'password_complexities', 'password_profiles', 'user_id_agents', 'user_id_settings',
    'administrators', 'admin_roles', 'admin_profiles', 'kerberos_keytabs', 'saml_servers',
  ],
  'WiFi & Switch': [
    ...FORTIGATE_CORE_WIFI_SWITCH_TABS,
    'physical_switches', 'virtual_switches',
    'switch_8021x_policies', 'switch_local_access_policies',
    'switch_lldp_profiles', 'switch_qos_policies', 'switch_vlan_policies',
  ],
  'System & Logs': [
    'automation_stitches', 'automation_triggers', 'automation_actions',
    'system_global', 'system_dns', 'system_ntp', 'email_alerts', 'replacement_messages', 'system_settings', 'device_setup_settings', 'panorama_scopes',
    'fctems', 'ssh_settings', 'affinity_interrupts', 'serial_ports',
    'ha_config', 'ha_configs', 'archived_ha_evidence', 'system_password_policies', 'system_storages',
    'snmp_sysinfo', 'snmp_communities', 'snmp_users', 'fortiguard',
    'syslog_settings', 'fortianalyzer_settings', 'log_fortiguard_settings',
    'log_memory_settings', 'log_disk_settings', 'log_settings', 'log_threat_weights',
    'log_forwarding_profiles', 'log_setting_categories',
    'syslog_server_profiles', 'email_server_profiles', 'snmptrap_server_profiles',
    'http_server_profiles', 'netflow_server_profiles', 'scp_server_profiles', 'ssh_server_profiles',
  ],
  'Diagnostics & Coverage': ['unresolved_references', 'references', 'relationships', 'extraction_coverage', 'source_inventory', 'on_demand_sniffers'],
}

const CHECKPOINT_SECTION_GROUPS: Record<string, string> = {
  policy_packages: 'Policies & NAT', access_layers: 'Policies & NAT',
  https_inspection_rules: 'Policies & NAT', implied_rules: 'Policies & NAT', mobile_access_rules: 'Policies & NAT',
  gateways: 'Interfaces & Network', clusters: 'Interfaces & Network',
  vpn_communities: 'VPN', vpn_domains: 'VPN', vtis: 'VPN', checkpoint_vpn_inspector: 'VPN',
  threat_profiles: 'Security Profiles', threat_rules: 'Security Profiles',
  threat_exceptions: 'Security Profiles', threat_layers: 'Security Profiles',
  management_users: 'Users & Auth', access_roles: 'Users & Auth',
  management_administrators: 'Users & Auth', permission_profiles: 'Users & Auth',
  collection_coverage: 'Diagnostics & Coverage',
}

const SECTION_KEY_TO_GROUP = new Map(
  Object.entries(SECTION_KEYS).flatMap(([group, keys]) => keys.map((key) => [key, group] as const)),
)
const SECTION_ORDER_RANK = new Map(
  Object.entries(SECTION_KEYS).map(([group, keys]) => [group, new Map(keys.map((key, index) => [key, index]))] as const),
)
const normalizedSectionCache = new WeakMap<unknown[], Map<string, ReportRow[]>>()

export function normalizeSectionRows(key: string, value: unknown): ReportRow[] {
  if (Array.isArray(value)) {
    let byKey = normalizedSectionCache.get(value)
    const cached = byKey?.get(key)
    if (cached) return cached
    const rows = value.filter(hasInventoryContent).map((item) => {
      const safe = safeValue(item)
      const row: ReportRow = safe === item && asRecord(item)['Source section'] === key ? item as ReportRow
        : item === null || typeof item !== 'object' || Array.isArray(item)
          ? { value: safe, 'Source section': key }
          : { ...asRecord(safe), 'Source section': key }
      if (key === 'source_inventory') return { ...row,
        source_path: row.source_path ?? row.path ?? row.domain,
        name: row.name ?? row.source_name,
        extraction_status: row.diagnostic_status ?? row.extraction_status ?? row.status ?? 'UNAVAILABLE' }
      if (key === 'extraction_coverage') return { ...row, source_path: row.source_path ?? row.path ?? row.domain,
        status: row.diagnostic_status ?? row.status }
      if (key === 'addresses' || key === 'addresses_ipv6') {
        const kind = addressKind(row)
        return row.address_kind === kind ? row : { ...row, address_kind: kind }
      }
      return row
    })
    if (!byKey) { byKey = new Map(); normalizedSectionCache.set(value, byKey) }
    byKey.set(key, rows)
    return rows
  }
  if (!hasInventoryContent(value)) return []
  const safe = safeValue(value)
  return normalizeSectionRows(key, [safe])
}

// Older FortiGate reports may contain a VDOM-only routing row. Suppress it
// only with affirmative empty-section evidence; missing evidence is unknown.
const ROUTING_SINGLETON_PATHS: Readonly<Record<string, string>> = {
  router_bgp: 'router bgp', router_ospf: 'router ospf', router_ospf6: 'router ospf6',
  router_rip: 'router rip', router_multicast: 'router multicast', router_settings: 'router setting',
}
const ROUTING_SCOPE_METADATA = new Set(['Source section', 'vdom', 'scope', 'cli_vdom', 'cli_scope', 'source_path', 'source_identity', 'source_inventory_order', 'start_line_number', 'end_line_number'])

export function confirmedEmptyRoutingRows(key: string, rows: ReportRow[], sections: ReportRow): ReportRow[] {
  const path = ROUTING_SINGLETON_PATHS[key]
  if (!path || !rows.length) return rows
  // Build scope evidence only for legacy rows without configuration content.
  const hasConfig = (row: ReportRow) => Object.entries(row).some(([field, value]) => !ROUTING_SCOPE_METADATA.has(field) && hasReportedValue(value))
  if (rows.every(hasConfig) || !Array.isArray(sections.source_inventory)) return rows
  const emptyByScope = new Map<unknown, boolean>()
  for (const item of sections.source_inventory) {
    const record = asRecord(item)
    if (record.source_path !== path) continue
    const scope = record.vdom ?? null
    emptyByScope.set(scope, emptyByScope.get(scope) !== false && record.extraction_status === 'EMPTY_SECTION')
  }
  return rows.filter(row => hasConfig(row) || emptyByScope.get(row.vdom ?? null) !== true)
}

export type SubtypeFilter = {
  id: string
  label: string
  count: number
}

const certificateStatuses = ['Within Validity Period', 'Expiring Soon', 'Expired', 'Not Yet Valid', 'Unverified']

function serviceSubtype(row: ReportRow): string {
  const raw = String(row.protocol ?? row.type ?? '').trim().toLowerCase()
  if (!raw) return 'other'
  if (raw.includes('icmp')) return 'icmp'
  if (/(tcp|udp|sctp)/.test(raw)) return 'tcp_udp'
  return 'other'
}

export function rowSubtypeId(subsectionKey: string, row: ReportRow, vendor?: string): string {
  if (vendor === 'cisco_ftd') {
    if (subsectionKey === 'unresolved_references') return String(row.resolution_status ?? row.status ?? 'unknown')
    if (subsectionKey === 'inspection_policies') return String(row.policy_type ?? 'unknown')
    if (subsectionKey === 'security_intelligence') return String(row.type ?? 'unknown')
    if (subsectionKey === 'generated_objects') return String(row.object_kind ?? 'unknown')
  }
  if (vendor === 'checkpoint' && subsectionKey === 'nat') return String(row.source_kind ?? 'unknown')
  if (vendor === 'juniper_srx') {
    if (subsectionKey === 'unresolved_references') return String(row.resolution_status ?? 'unknown')
    if (subsectionKey === 'juniper_reference_compatibility') return String(row.version_compatibility ?? 'unknown')
    if (subsectionKey === 'nat') return String(row.translation_type ?? 'unknown')
    if (subsectionKey === 'policies') return String(row.policy_scope ?? 'unknown')
    if (subsectionKey === 'group_inheritance' || subsectionKey === 'inheritance') return String(row.record_type ?? 'unknown')
    if (subsectionKey === 'effective_objects') return String(row.source_presence ?? 'unknown')
  }
  if (isCoverageSection(subsectionKey)) return coverageStatusId(row)
  if (subsectionKey === 'certificates') {
    const status = String(row.certificate_status ?? '')
    return certificateStatuses.includes(status) ? status : 'Unverified'
  }
  if (typeof row.usage_status === 'string' && 'referencing_policies' in row) return row.usage_status
  if (subsectionKey === 'addresses' || subsectionKey === 'addresses_ipv6') return addressKind(row)
  if (subsectionKey === 'services') return serviceSubtype(row)
  return 'all'
}

export function subtypeFilterTabs(subsectionKey: string, rows: ReportRow[], vendor?: string): SubtypeFilter[] {
  if (!rows.length) return []
  if (vendor === 'cisco_ftd' && ['unresolved_references', 'inspection_policies', 'security_intelligence', 'generated_objects'].includes(subsectionKey)) {
    const labels: Record<string, string> = { UNRESOLVED: 'Missing from source', AMBIGUOUS: 'Ambiguous',
      UNSUPPORTED_FORMAT: 'Unsupported format', OUT_OF_SCOPE: 'Outside scope', WRONG_KIND: 'Wrong object type',
      UNVERIFIED: 'Unverified' }
    const counts = new Map<string, number>()
    for (const row of rows) {
      const id = rowSubtypeId(subsectionKey, row, vendor)
      counts.set(id, (counts.get(id) ?? 0) + 1)
    }
    return [{ id: 'all', label: 'All', count: rows.length },
      ...[...counts].map(([id, count]) => ({ id, label: labels[id] ?? id, count }))]
  }
  if (vendor === 'checkpoint' && subsectionKey === 'nat') {
    const labels: Record<string, string> = { manual_rule: 'Manual NAT', auto_generated_rule: 'Generated NAT', automatic_object_settings: 'Automatic object NAT', unknown: 'Unknown' }
    const counts = new Map<string, number>()
    for (const row of rows) {
      const id = rowSubtypeId(subsectionKey, row, vendor)
      counts.set(id, (counts.get(id) ?? 0) + 1)
    }
    return [{ id: 'all', label: 'All', count: rows.length }, ...[...counts].map(([id, count]) => ({ id, label: labels[id] ?? id, count }))]
  }
  if (vendor === 'juniper_srx') {
    const juniperLabels: Record<string, Record<string, string>> = {
      unresolved_references: { UNRESOLVED: 'Missing', AMBIGUOUS: 'Ambiguous', UNVERIFIED: 'Unverified', VERSION_UNSUPPORTED: 'Unsupported version' },
      juniper_reference_compatibility: { UNKNOWN: 'Release unverified', UNSUPPORTED: 'Unsupported syntax' },
      nat: { source: 'Source NAT', destination: 'Destination NAT', static: 'Static NAT' },
      policies: { zone: 'Zone policies', global: 'Global policies' },
      group_inheritance: { statement: 'Statements', candidate: 'Candidates', activation: 'Inactive hierarchies', issue: 'Resolution issues' },
      inheritance: { statement: 'Statements', candidate: 'Candidates' },
      effective_objects: { EXPLICIT: 'Explicit origin', INHERITED_ONLY: 'Inherited only' },
    }
    const labels = juniperLabels[subsectionKey]
    if (labels) {
      const counts = new Map<string, number>()
      for (const row of rows) {
        const id = rowSubtypeId(subsectionKey, row, vendor)
        counts.set(id, (counts.get(id) ?? 0) + 1)
      }
      const ids = [...new Set([...Object.keys(labels), ...counts.keys()])].filter(id => counts.has(id))
      return [{ id: 'all', label: 'All', count: rows.length }, ...ids.map(id => ({ id, label: labels[id] ?? id, count: counts.get(id) ?? 0 }))]
    }
  }
  if (isCoverageSection(subsectionKey)) {
    const counts = new Map<string, number>()
    for (const row of rows) {
      const id = coverageStatusId(row)
      counts.set(id, (counts.get(id) ?? 0) + 1)
    }
    const order = ['EXTRACTED', 'EXTRACTED_WITH_EXTRA', 'PARTIAL', 'SOURCE_ONLY', 'UNSUPPORTED', 'EMPTY', 'EXCLUDED', 'UNAVAILABLE', ...Object.keys(COVERAGE_STATUS_LABELS), ...counts.keys()]
    return [{ id: 'all', label: 'All', count: rows.length }, ...[...new Set(order)].filter(id => counts.has(id)).map(id => ({ id, label: coverageStatusLabel(id), count: counts.get(id) ?? 0 }))]
  }
  if (subsectionKey === 'certificates' && rows.some(row => typeof row.certificate_status === 'string')) {
    const counts = new Map<string, number>()
    for (const row of rows) {
      const status = rowSubtypeId(subsectionKey, row)
      counts.set(status, (counts.get(status) ?? 0) + 1)
    }
    return [{ id: 'all', label: 'All certificates', count: rows.length },
      ...certificateStatuses.map(status => ({ id: status, label: status, count: counts.get(status) ?? 0 }))]
  }
  const labels: Record<string, Record<string, string>> = {
    ...(rows[0].referencing_policies ? { [subsectionKey]: {
      Referenced: 'Referenced', 'No References Found': 'No References Found', Unverified: 'Unverified',
    } } : {}),
    addresses: ADDRESS_KIND_LABELS,
    addresses_ipv6: ADDRESS_KIND_LABELS,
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

const FTD_GROUPS: Record<string, string> = {
  vpn_policy_settings: 'VPN',
  network_discovery: 'Security Profiles',
  rule_classifications: 'Security Profiles',
  external_ca_metadata: 'Users & Auth',
  file_lists: 'Objects',
  geolocation_configuration: 'Objects',
  url_reputation: 'Security Profiles',
  inspection_settings: 'Security Profiles',
  intrusion_policies: 'Security Profiles',
  network_analysis_policies: 'Security Profiles',
  variable_sets: 'Security Profiles',
  dns_policies: 'Security Profiles',
  file_policies: 'Security Profiles',
  decryption_policies: 'Security Profiles',
  security_intelligence_policies: 'Security Profiles',
  access_control_policies: 'Policies & NAT',
  prefilter_policies: 'Policies & NAT',
  prefilter_rules: 'Policies & NAT',
  archived_acl_evidence: 'Policies & NAT',
  archived_object_evidence: 'Objects',
  archived_platform_evidence: 'System & Logs',
  fmc_system_configuration: 'System & Logs',
  fmc_protocol_inspection: 'Security Profiles',
  fmc_interface_settings: 'Interfaces & Network',
  fmc_routing_settings: 'Interfaces & Network',
  identity_policies: 'Users & Auth',
  realms: 'Users & Auth',
  fmc_users: 'Users & Auth',
  realm_user_groups: 'Users & Auth',
  realm_users: 'Users & Auth',
  local_realm_users: 'Users & Auth',
  url_categories: 'Objects',
  security_zones: 'Objects',
  ra_vpn_policies: 'VPN',
  ra_vpn_connection_profiles: 'VPN',
  group_policies: 'VPN',
  ike_policies: 'VPN',
  ipsec_proposals: 'VPN',
  address_pools: 'VPN',
  intrusion_rule_overrides: 'Security Profiles',
  access_control_logging_settings: 'System & Logs',
  fmc_coverage: 'Diagnostics & Coverage',
}

export function reportSections(sections: ReportRow, canonical: Record<string, ReportRow[] | string> = {}, vendor?: string,
  deferred: Record<string, number> = {}) {
  const entries = { ...sections }
  for (const [key, count] of Object.entries(deferred)) {
    if (count > 0 && !(key in entries)) entries[key] = []
  }
  for (const [key, result] of Object.entries(canonical)) {
    if (Array.isArray(result)) entries[key] = result
  }
  // PAN-OS publishes the same objects under both keys. The applications
  // projection carries the IDs used by policy references and search.
  if (vendor === 'palo_alto' && Array.isArray(entries.applications) && entries.applications.length) {
    delete entries.custom_applications
  }
  // The legacy combined inspection view remains available to older reports.
  if (vendor === 'cisco_ftd' && Object.keys(entries).some(key =>
    ['intrusion_policies', 'network_analysis_policies', 'dns_policies', 'identity_policies', 'prefilter_policies', 'variable_sets'].includes(key)
    && (deferred[key] > 0 || (Array.isArray(entries[key]) && entries[key].length)))) {
    delete entries.inspection_policies
  }
  const juniper = vendor === 'juniper_srx' ? JUNIPER_SECTION_GROUPS : undefined
  const groups: Array<{ label: string; subsections: Array<{ key: string; rows: ReportRow[]; count: number }>; totalRows: number; rows: ReportRow[] }> = []
  for (const [key, value] of Object.entries(entries)) {
    if (key === 'validation' || key.startsWith('_')) continue
    const normalized = key.toLowerCase().replace(/[ -]/g, '_')
    const archivedSettings = vendor === 'cisco_ftd' && Boolean(deferred.fmc_system_configuration || entries.fmc_system_configuration)
    if (archivedSettings && ['system_settings', 'archived_platform_evidence', 'archived_ha_evidence',
      'archived_object_evidence', 'archived_acl_evidence', 'archived_interface_evidence', 'archived_vpn_evidence',
      'access_control_logging_settings', 'fmc_coverage', 'unresolved_references'].includes(normalized)) continue
    if ((entries._diagnostic_references_in_findings && ['unresolved_references', 'fmc_coverage', 'juniper_reference_compatibility'].includes(normalized)) || (vendor === 'checkpoint' && normalized === 'collection_coverage')) continue
    const derivedJunosGroup = vendor === 'juniper_srx' && entries._diagnostic_references_in_findings &&
      ['effective_objects', 'inheritance', 'group_inheritance', 'detailed_provenance'].includes(normalized) ? 'Objects' : undefined
    const label = derivedJunosGroup ?? (normalized === 'on_demand_sniffers' && entries._diagnostic_references_in_findings ? 'Interfaces & Network' : undefined) ?? (vendor === 'cisco_ftd' ? FTD_GROUPS[normalized] : undefined) ?? (juniper && Object.keys(juniper).find(group => juniper[group].includes(normalized))) ?? (vendor === 'checkpoint' ? CHECKPOINT_SECTION_GROUPS[normalized] : undefined) ?? SECTION_KEY_TO_GROUP.get(normalized) ?? 'Other Configurations'
    let group = groups.find((item) => item.label === label)
    if (!group) {
      let flattenedRows: ReportRow[] | undefined
      group = {
        label,
        subsections: [],
        totalRows: 0,
        get rows() { return flattenedRows ??= this.subsections.flatMap((section) => section.rows) },
      }
      groups.push(group)
    }
    const loaded = Array.isArray(canonical[key])
    const sourceRows = normalizeSectionRows(key, value)
    const normalizedRows = vendor === 'palo_alto' && ['applications', 'custom_applications'].includes(normalized)
      ? sourceRows.map(row => ({ ...row, ...applicationIdentification(row) })) : sourceRows
    const rows = vendor === 'fortigate' ? confirmedEmptyRoutingRows(key, normalizedRows, entries) : normalizedRows
    // A completed deferred fetch is authoritative, including an empty result.
    const count = loaded ? rows.length : rows.length || deferred[key] || 0
    group.subsections.push({ key, rows, count })
    group.totalRows += count
  }
  for (const group of groups) {
    const rankByKey = SECTION_ORDER_RANK.get(group.label)
    group.subsections.sort((a, b) => {
      const rank = (key: string) => rankByKey?.get(key.toLowerCase().replace(/[ -]/g, '_')) ?? rankByKey?.size ?? 0
      return rank(a.key) - rank(b.key)
    })
  }
  return groups
}

const CANONICAL_EXCLUDED_SUBSECTIONS: Readonly<Record<string, ReadonlySet<string>>> = {
  Objects: new Set(['generated_objects', 'archived_object_evidence']),
  'Interfaces & Network': new Set(['interface_topology', 'archived_interface_evidence']),
  'Policies & NAT': new Set(['archived_acl_evidence']),
  VPN: new Set(['archived_vpn_evidence']),
  'System & Logs': new Set(['archived_ha_evidence', 'archived_platform_evidence']),
}

export function reportSectionRowCount(
  section: ReturnType<typeof reportSections>[number] | undefined,
  vendor?: string,
) {
  if (!section) return null
  if (vendor === 'cisco_ftd') {
    const excluded = CANONICAL_EXCLUDED_SUBSECTIONS[section.label]
    const hasRules = section.label === 'Policies & NAT' && section.subsections.some(item => item.key === 'policies' && item.count > 0)
    const canonical = section.subsections.filter(item => {
      const key = item.key.toLowerCase().replace(/[ -]/g, '_')
      if (excluded?.has(key)) return false
      if (hasRules && key === 'access_control_policies') return false
      return true
    })
    return canonical.reduce((sum, item) => sum + item.count, 0)
  }
  if (section.label === 'Interfaces & Network') {
    const iface = section.subsections.find((item) => item.key.toLowerCase().replace(/[ -]/g, '_') === 'interfaces')
    if (iface) return iface.count
    if (section.subsections.some((item) => item.key.toLowerCase().replace(/[ -]/g, '_') === 'interface_topology')) return null
  }
  return section.totalRows
}

export function activeSubsection(subsections: Array<{ key: string; rows: ReportRow[] }>, requested: string) {
  return subsections.find((item) => item.key === requested) ?? subsections.find((item) => item.rows.length > 0) ?? subsections[0]
}


/** UI-only functional groups. Keep raw section identifiers and ownership unchanged. */
export const SYSTEM_LOG_CATEGORIES: Record<string, string[]> = {
  General: ['fmc_system_configuration', 'system_global', 'system_dns', 'system_ntp', 'replacement_messages', 'system_settings', 'fortiguard', 'device_setup_settings', 'system_storages', 'panorama_scopes', 'fctems', 'affinity_interrupts', 'serial_ports'],
  'Admin Access': ['ssh_settings', 'system_password_policies'],
  HA: ['ha_config', 'ha_configs', 'juniper_chassis_cluster', 'juniper_redundancy_groups', 'archived_ha_evidence'],
  Monitoring: ['email_alerts', 'snmp_sysinfo', 'snmp_communities', 'snmp_users', 'snmptrap_server_profiles', 'netflow_server_profiles'],
  Logging: ['log_settings', 'syslog_settings', 'fortianalyzer_settings', 'log_fortiguard_settings', 'log_memory_settings', 'log_disk_settings', 'log_threat_weights', 'log_forwarding_profiles', 'log_setting_categories', 'syslog_server_profiles', 'access_control_logging_settings'],
  Automation: ['automation_stitches', 'automation_triggers', 'automation_actions'],
  'Server Profiles': ['email_server_profiles', 'http_server_profiles', 'scp_server_profiles', 'ssh_server_profiles'],
}

const SYSTEM_INVENTORY_SECTIONS = new Set([
  'automation_stitches', 'automation_triggers', 'automation_actions', 'fctems', 'replacement_messages',
  'snmp_communities', 'snmp_users', 'juniper_redundancy_groups', 'archived_ha_evidence',
  'panorama_scopes', 'system_storages', 'affinity_interrupts', 'serial_ports',
  'log_forwarding_profiles', 'log_setting_categories', 'syslog_server_profiles', 'snmptrap_server_profiles',
  'netflow_server_profiles', 'email_server_profiles', 'http_server_profiles', 'scp_server_profiles', 'ssh_server_profiles',
])

export function isSystemInventorySection(section: string): boolean {
  return SYSTEM_INVENTORY_SECTIONS.has(section)
}

export const systemTabLabels: Record<string, string> = {
  fmc_system_configuration: 'Settings', fmc_protocol_inspection: 'Protocol Inspection',
  fmc_interface_settings: 'Interface Settings', fmc_routing_settings: 'Routing Settings',
  system_global: 'Global', system_dns: 'DNS', system_ntp: 'NTP', system_settings: 'Settings',
  email_alerts: 'Email Alerts', replacement_messages: 'Replacement Messages',
  device_setup_settings: 'Device Setup', system_storages: 'Storage', panorama_scopes: 'Panorama Scopes',
  ssh_settings: 'SSH', system_password_policies: 'Password Policy', ha_config: 'HA Configuration', ha_configs: 'HA Configuration',
  juniper_chassis_cluster: 'Chassis Cluster', juniper_redundancy_groups: 'Redundancy Groups', archived_ha_evidence: 'Archived HA Evidence',
  snmp_sysinfo: 'SNMP System', snmp_communities: 'SNMP Communities', snmp_users: 'SNMP Users',
  snmptrap_server_profiles: 'SNMP Trap Profiles', netflow_server_profiles: 'NetFlow Profiles',
  log_settings: 'Settings', syslog_settings: 'Syslog', fortianalyzer_settings: 'FortiAnalyzer',
  log_fortiguard_settings: 'FortiCloud', log_memory_settings: 'Memory', log_disk_settings: 'Disk',
  log_threat_weights: 'Threat Weights', log_forwarding_profiles: 'Forwarding Profiles', log_setting_categories: 'Log Categories',
  syslog_server_profiles: 'Syslog Profiles', access_control_logging_settings: 'Access Control Logging',
  automation_stitches: 'Stitches', automation_triggers: 'Triggers', automation_actions: 'Actions',
}
