import {
  asRecord,
  asRows,
  cellSummary,
  isMonoColumn,
  rowSemanticClass,
  safeValue,
  sensitiveKey,
  topologyRowIdentity,
  type ReportRow,
} from './reportFormatting.ts'
import { writeCsvRows } from './reportCsv.ts'
import {
  CHECKPOINT_COLUMNS,
  CISCO_FTD_COLUMNS,
  FORTIGATE_COLUMNS,
  FORTIGATE_DETAILS,
  PANOS_DETAILS,
  PANOS_COLUMNS,
  TABLE_COLUMN_LABELS,
} from './reportSchemas.ts'
export {
  asRecord,
  asRows,
  cellBadgeVariant,
  cellSummary,
  cellTooltip,
  columnWidth,
  compactValue,
  isMonoColumn,
  interfaceAddressDisplay,
  reportSearchText,
  rowSemanticClass,
  safeValue,
  sensitiveKey,
  topologyRowIdentity,
  type ReportRow,
} from './reportFormatting.ts'
export { csvEscape } from './reportCsv.ts'
export { VALIDATION_TARGETS, validationTarget } from './validationTargets.ts'
export { FORTIGATE_CORE_WIFI_SWITCH_TABS, rowSubtypeId, subtypeFilterTabs, reportSections, reportSectionRowCount, activeSubsection } from './presentation/sectionGrouping.ts'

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
    if (row.name == null || (row.object_family != null && row.object_family !== 'interface')) return row
    const candidates = inventoryByName.get(row.name)
    if (!candidates?.length) return row
    const rowScope = row.vdom ?? row.scope
    const rowIdentity = Array.isArray(row.source_identity) ? JSON.stringify(row.source_identity) : null
    const uniqueByName = topologyByName.get(row.name) === 1 && candidates.length === 1
    let match: ReportRow | null = null
    for (const item of candidates) {
      const itemScope = item.vdom ?? item.scope
      const itemIdentity = Array.isArray(item.source_identity) ? JSON.stringify(item.source_identity) : null
      if (rowIdentity && itemIdentity) {
        if (rowIdentity !== itemIdentity) continue
      } else {
        const matched = rowScope != null && itemScope != null ? rowScope === itemScope : uniqueByName
        if (!matched) continue
      }
      if (match !== null) return row
      match = item
    }
    if (!match) return row
    const merged: ReportRow = { ...row }
    const topologyFields = new Set([
      'topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth',
      'topology_relation_type', 'topology_issues', 'topology_relationships',
    ])
    for (const key in match) {
      if (Object.hasOwn(match, key) && key !== 'Source section' && !topologyFields.has(key)) merged[key] = match[key]
    }
    merged['Source section'] = row['Source section']
    return merged
  })
}

export function interfaceTopologyViewRows(
  allowedRows: ReportRow[],
  matchingRows: ReportRow[],
  options: { searching: boolean; collapsedIds: Set<string>; sortKey?: string | null; ascending?: boolean },
): ReportRow[] {
  const rowIndexes = new Map(allowedRows.map((row, index) => [row, index]))
  const rowId = (row: ReportRow) => topologyRowIdentity(row, rowIndexes.get(row) ?? 0)
  const allIds = new Map(allowedRows.map((row) => [rowId(row), row]))
  const visibleIds = new Set(matchingRows.map(rowId))
  if (options.searching) {
    for (const row of matchingRows) {
      let parentId = typeof row.topology_parent_id === 'string' ? row.topology_parent_id : null
      const ancestors = new Set<string>()
      while (parentId && allIds.has(parentId) && !visibleIds.has(parentId) && !ancestors.has(parentId)) {
        ancestors.add(parentId)
        visibleIds.add(parentId)
        const parent = allIds.get(parentId)!
        parentId = typeof parent.topology_parent_id === 'string' ? parent.topology_parent_id : null
      }
    }
  }
  const candidates = allowedRows.filter((row, index) => visibleIds.has(topologyRowIdentity(row, index)))
  const candidateIds = new Set(candidates.map(rowId))
  const children = new Map<string, ReportRow[]>()
  for (const row of candidates) {
    const parentId = typeof row.topology_parent_id === 'string' ? row.topology_parent_id : ''
    const group = children.get(parentId) ?? []
    group.push(row)
    children.set(parentId, group)
  }
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })
  const compare = (left: ReportRow, right: ReportRow) => {
    const key = options.sortKey
    if (!key) return 0
    const text = (row: ReportRow) => {
      const value = row[key]
      return value == null ? '' : typeof value === 'object' ? cellSummary(value) : String(value)
    }
    const a = text(left)
    const b = text(right)
    const aNumber = a === '' ? Number.NaN : Number(a)
    const bNumber = b === '' ? Number.NaN : Number(b)
    const order = !Number.isNaN(aNumber) && !Number.isNaN(bNumber) ? aNumber - bNumber : collator.compare(a, b)
    return order * (options.ascending === false ? -1 : 1)
  }
  const ordered: ReportRow[] = []
  const visited = new Set<string>()
  const visit = (siblings: ReportRow[]) => {
    if (options.sortKey) siblings.sort(compare)
    for (const row of siblings) {
      const id = rowId(row)
      if (visited.has(id)) continue
      visited.add(id)
      ordered.push(row)
      if (!options.searching && options.collapsedIds.has(id)) continue
      visit(children.get(id) ?? [])
    }
  }
  const roots = candidates.filter((row) => !candidateIds.has(String(row.topology_parent_id ?? '')))
  visit(roots.length ? roots : candidates)
  return ordered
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
    system_global: 'System global', system_dns: 'System DNS', system_ntp: 'System NTP',
    ha_config: 'HA configuration', snmp_sysinfo: 'SNMP sysinfo', snmp_communities: 'SNMP communities', snmp_users: 'SNMP users',
    fortiguard: 'FortiGuard', router_bgp: 'BGP router', router_ospf: 'OSPF router', router_ospf6: 'OSPFv3 router', router_rip: 'RIP router',
    policy_routes: 'Policy routes', prefix_lists: 'Prefix lists', route_maps: 'Route maps', aspath_lists: 'AS-path lists',
    community_lists: 'Community lists', router_multicast: 'Multicast router', multicast_addresses: 'Multicast addresses', multicast_policies: 'Multicast policies', system_ipam: 'System IPAM', fortiextenders: 'FortiExtenders',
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
  return labels[key] ?? key.replace(/_/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase())
}
export function tableColumnLabel(key: string): string {
  return TABLE_COLUMN_LABELS[key] ?? fieldLabel(key)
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
        || (subsection === 'interface_topology' && ['topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth'].includes(key))
        || key === 'hierarchy_parent_index'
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
    ? ['name', 'display_name', 'alias', 'description', 'vdom', 'domain_id', 'device_name', 'device_id', 'scope', 'kind', 'role', 'ip', 'vlanid', 'security_zone', 'sdwan_zone', 'vrf', 'status', 'issues', 'topology_issues', 'prefix', 'parent', 'members', 'aggregate', 'physical_interfaces', 'path', 'topology_path', 'topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth']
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
const FORTIGATE_INTERFACE_DEFAULT_COLUMNS = new Set([
  'name', 'alias', 'description', 'vdom', 'domain_id', 'device_name', 'device_id', 'scope',
  'kind', 'ip', 'vlanid', 'parent', 'hierarchy_parent', 'relationship_type', 'aggregate', 'members',
  'physical_interfaces', 'topology_path', 'fortilink_role', 'security_zone', 'sdwan_zone', 'status',
  'issues', 'topology_issues',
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
  if (subsection === 'interface_topology') {
    const preferredInterfaces = vendor === 'fortigate' ? FORTIGATE_INTERFACE_DEFAULT_COLUMNS : INTERFACE_DEFAULT_COLUMNS
    return filterVdom(columns.filter((key) => preferredInterfaces.has(key)))
  }
  const preferred = vendor === 'fortigate' ? FORTIGATE_COLUMNS[subsection]
    : vendor === 'cisco_ftd' ? CISCO_FTD_COLUMNS[subsection]
      : vendor === 'checkpoint' ? CHECKPOINT_COLUMNS[subsection]
        : undefined
  const selected = preferred ? columns.filter((key) => preferred.includes(key)) : []
  return filterVdom(selected.length ? selected : columns.slice(0, 8))
}
export function detailGroups(row: ReportRow, subsection = '', vendor = '') {
  const definitions: Array<[string, string[]]> = [
    ['Identity', ['name', 'policy_id', 'rule_id', 'rule_uuid', 'rule_order', 'source_order', 'source_id', 'route_id', 'policy_name', 'display_name', 'object_name', 'source_name', 'vdom', 'scope', 'Source section']],
    ...(vendor === 'cisco_ftd' ? [['Source scope', ['source_context', 'domain_id', 'device_id', 'device_name',
      'virtual_router_id', 'virtual_router_name', 'parent_policy_id', 'parent_policy_name']]] as Array<[string, string[]]> : []),
    ...((vendor === 'fortigate' ? FORTIGATE_DETAILS[subsection] : vendor === 'palo_alto' ? PANOS_DETAILS[subsection] : undefined)
      ?? [['Reported fields', defaultColumns([row], subsection, vendor)]]),
    ['Additional fields', Object.keys(row)],
  ]
  const used = new Set<string>()
  const empty: Array<[string, unknown]> = []
  const groups = definitions.map(([title, keys]) => ({
    title, fields: keys.flatMap((key): Array<[string, unknown]> => {
      if (used.has(key) || !Object.hasOwn(row, key) || sensitiveKey(key, row[key]) || (subsection === 'interface_topology' && ['topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth', 'hierarchy_parent_index'].includes(key)) || (vendor === 'palo_alto' && key === 'policy_id')) return []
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

export function downloadCsvRows(
  columns: string[],
  rows: ReportRow[],
  filename: string,
  headerLookup: (col: string) => string = fieldLabel,
) {
  writeCsvRows(csvColumnsForRows(columns, rows), rows, filename, headerLookup)
}

export function csvColumnsForRows(columns: string[], rows: ReportRow[]) {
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
