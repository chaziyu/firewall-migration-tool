export type ReportRow = Record<string, unknown>

const SENSITIVE_KEY = /raw_extra|password(?!_configured$)|secret(?!_configured$)|credential(?!_configured$)|token(?!_configured$)|private.?key(?!_configured$)|pre.?shared.?key(?!_configured$)|psk(?!_configured$)/i
const AUTHENTICATION_METADATA = new Set([
  'password_label', 'save_user_credentials', 'domain_credentials', 'user_credential_or_client_cert_required',
  'fortitoken', 'passwd_policy', 'passwd_time', 'password_policy', 'password_profile', 'admin_password_policy',
  'password_policy_scope', 'password_expiry_warning', 'password_renewal', 'password_encoding', 'reuse_password',
  'login_password_change', 'login_passwd_change', 'password_protected', 'expiration_period',
  'expiration_warning_period', 'post_expiration_grace_period', 'post_expiration_admin_login_count',
  'minimum_length', 'password_history_count', 'new_password_differs_by_characters',
])

export function sensitiveKey(key: string, value?: unknown) {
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
  const tokens: string[] = []
  const pending: Array<{ value: unknown; key?: string }> = [{ value: row }]
  while (pending.length) {
    const { value, key } = pending.pop()!
    if (key && sensitiveKey(key, value)) continue
    if (value == null) continue
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      tokens.push(String(value))
    } else if (Array.isArray(value)) {
      for (let i = value.length - 1; i >= 0; i--) pending.push({ value: value[i] })
    } else if (typeof value === 'object') {
      const entries = Object.entries(value)
      for (let i = entries.length - 1; i >= 0; i--) {
        const [name, item] = entries[i]
        tokens.push(name)
        pending.push({ value: item, key: name })
      }
    }
  }
  const text = tokens.join('\u0000').toLowerCase()
  reportSearchIndex.set(row, text)
  return text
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

export function columnWidth(key: string) {
  if (['policy_id', 'rule_id', 'route_id', 'id', 'position', 'sequence', 'action', 'status', 'disabled', 'vdom', 'scope', 'distance', 'pfs', 'nat', 'type', 'kind', 'role', 'protocol', 'address_family', 'mode'].includes(key)) return 'short'
  if (['name', 'policy_name', 'display_name'].includes(key)) return 'identity'
  return 'content'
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

export function interfaceAddressDisplay(value: unknown): unknown {
  if (typeof value !== 'string' || value.includes('/')) return value
  const parts = value.trim().split(/\s+/)
  if (parts.length !== 2 || !parts.every((part) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(part))) return value
  const octets = parts.map((part) => part.split('.').map(Number))
  if (octets.some((items) => items.some((item) => !Number.isInteger(item) || item < 0 || item > 255))) return value
  const bits = octets[1].map((item) => item.toString(2).padStart(8, '0')).join('')
  if (!/^1*0*$/.test(bits)) return value
  return `${parts[0]}/${bits.indexOf('0') < 0 ? 32 : bits.indexOf('0')}`
}

export function topologyRowIdentity(row: ReportRow, index: number): string {
  return typeof row.topology_id === 'string' ? row.topology_id : `legacy:${index}`
}

export const COVERAGE_STATUS_LABELS: Record<string, string> = {
  EXTRACTED: 'Extracted', TYPED: 'Typed', COMPLETE: 'Complete',
  PARTIAL: 'Partial', SOURCE_ONLY: 'Source only', NOT_PRESENT: 'Not present',
  TYPED_WITH_RAW_EXTRA: 'Typed with raw extra', MODEL_GAP: 'Model gap',
  EMPTY_SECTION: 'Empty section', UNSUPPORTED: 'Unsupported', UNKNOWN: 'Unknown',
  IGNORED: 'Ignored', PARSE_ERROR: 'Parse error',
}

export function coverageStatusId(row: ReportRow): string {
  return String(row.status ?? row.extraction_status ?? 'UNKNOWN').trim().toUpperCase() || 'UNKNOWN'
}

export function coverageStatusLabel(value: unknown): string {
  const key = String(value ?? 'UNKNOWN').trim().toUpperCase()
  return COVERAGE_STATUS_LABELS[key] ?? (key ? key[0] + key.slice(1).toLowerCase().replaceAll('_', ' ') : 'Unknown')
}

export function isCoverageSection(subsection: string): boolean {
  return subsection === 'extraction_coverage' || subsection === 'source_inventory'
}

export function isInterfaceSection(subsection: string): boolean {
  return subsection === 'interfaces' || subsection === 'interface_topology'
}

export function interfaceReviewLabel(row: ReportRow): string {
  const hasIssues = (value: unknown) => Array.isArray(value) ? value.length > 0
    : typeof value === 'string' && !['', '—', 'none', '[]'].includes(value.trim().toLowerCase())
  if (hasIssues(row.topology_issues) || hasIssues(row.issues)) return 'Topology issue'
  if (['PARTIAL', 'SOURCE_ONLY'].includes(String(row.extraction_status ?? '').trim().toUpperCase())) return 'Review'
  return ''
}

export function interfaceDisabledCell(key: string, value: unknown): boolean {
  const val = String(value ?? '').trim().toLowerCase()
  if (key === 'disabled') return ['yes', 'true', '1', 'disable', 'disabled'].includes(val)
  if (key === 'enabled') return ['no', 'false', '0', 'disable', 'disabled'].includes(val)
  return ['status', 'effective_status', 'admin', 'admin_status'].includes(key)
    && ['disable', 'disabled', 'false'].includes(val)
}

export function interfaceRowAccent(row: ReportRow): 'aggregate' | 'vlan' | 'issue' | null {
  if (interfaceReviewLabel(row)) return 'issue'
  const kind = String(row.kind ?? row.interface_family ?? row.type ?? row.object_family ?? '').trim().toLowerCase()
  const normalized = kind.replace(/[-_\s]/g, '')
  // Tunnels, VPN definitions, zones and loopbacks are not VLANs, even when
  // a vendor supplies additional numeric or logical-interface metadata.
  if (['zone', 'vpn', 'ipsec', 'tunnel', 'loopback'].some(value => normalized.includes(value))) return null
  if (normalized.includes('switch') || normalized.includes('aggregate') || ['redundant', 'ae', 'bond', 'bonding', 'portchannel', 'lag', 'lacp'].includes(normalized)) return 'aggregate'
  const hasVlanTag = [row.vlanid, row.vlan_id, row.tag].some(value =>
    (typeof value === 'number' || typeof value === 'string' && /^\d+$/.test(value.trim()))
    && Number.isInteger(Number(value)) && Number(value) >= 1 && Number(value) <= 4094)
  if (normalized.includes('vlan') || normalized.includes('subinterface') || normalized === 'sub' || hasVlanTag) return 'vlan'
  return null
}

// Scope the neutral inventory treatment to reviewed configuration sections.
const POLICY_ACTION_SECTIONS = new Set([
  'policies', 'security_policies', 'security_rules', 'default_security_rules',
  'proxy_policies', 'auth_policies', 'local_in_policies', 'access_control_policies',
  'access_rules', 'https_inspection_rules', 'implied_rules', 'mobile_access_rules',
  'fortigate_auth_rules', 'authentication_rules', 'app_override_rules',
  'dos_policies', 'dos_rules', 'decryption_rules', 'tunnel_inspect_rules',
  'prefilter_rules', 'archived_acl_evidence', 'juniper_firewall_filters',
])
const FLAT_INVENTORY_SECTIONS = new Set([
  ...POLICY_ACTION_SECTIONS,
  'nat', 'nat_rules', 'translations', 'central_snat', 'vips', 'vip_groups', 'ip_pools',
  'proxy_addresses', 'policy_packages', 'access_layers', 'dos_policy_anomalies',
  'shaping_policies', 'auth_schemes', 'qos_rules', 'pbf_rules', 'prefilter_policies',
  'juniper_nat_pools', 'juniper_nat_proxy',
  'addresses', 'addresses_ipv6', 'address_groups', 'address6_templates', 'wildcard_fqdns',
  'services', 'service_groups', 'service_categories', 'internet_service_names',
  'schedules', 'schedule_groups', 'time_ranges', 'network_objects', 'network_groups',
  'protocol_port_objects', 'generated_objects', 'url_objects', 'protocol_options',
  'per_ip_shapers', 'traffic_shapers', 'virtual_servers', 'ldb_monitors',
  'applications', 'application_groups', 'regions', 'external_lists', 'custom_url_categories',
  'data_patterns', 'custom_threats', 'tags', 'device_objects', 'hip_objects', 'hip_profiles',
  'session_ttl_ports', 'session_helpers', 'external_resources', 'firewall_regions', 'vendor_macs', 'sdn_proxies',
  'file_lists', 'geolocation_configuration', 'url_categories', 'security_zones', 'juniper_address_books',
  'routes', 'static_routes', 'routing_instances', 'virtual_routers', 'logical_routers',
  'router_settings', 'router_bgp', 'router_ospf', 'router_ospf6', 'router_rip',
  'policy_routes', 'prefix_lists', 'route_maps', 'aspath_lists', 'community_lists',
  'router_multicast', 'multicast_addresses', 'multicast_policies',
  'juniper_apbr_path_groups', 'juniper_apbr_sla_rules',
  'sdwan', 'sdwan_rules', 'vpn_inspector', 'vpn_tunnels', 'vpn_phase2',
  'archived_vpn_evidence', 'policy_vpn_phase1', 'policy_vpn_phase2', 'ipsec_profiles',
  'ssl_vpn_settings', 'ssl_vpn_realms', 'ssl_vpn_bookmarks', 'ssl_vpn_portals',
  'ssl_vpn_clients', 'ssl_vpn_host_check_software', 'ike_gateways', 'ike_crypto_profiles',
  'ipsec_crypto_profiles', 'ipsec_tunnels', 'gre_tunnels', 'globalprotect_portals',
  'globalprotect_gateways', 'gp_clientless_apps', 'gp_clientless_app_groups', 'gp_mdms',
  'kmip_servers', 'system_ike', 'vpn_communities', 'vpn_domains', 'vtis', 'checkpoint_vpn_inspector',
  'vpn_policy_settings', 'ra_vpn_policies', 'ra_vpn_connection_profiles', 'group_policies',
  'ike_policies', 'ipsec_proposals', 'address_pools', 'juniper_ike_policies', 'juniper_ike_proposals',
  'juniper_ipsec_policies', 'juniper_ipsec_proposals', 'juniper_remote_access', 'juniper_traffic_selectors',
])

export function isFlatInventorySection(subsection: string): boolean {
  return FLAT_INVENTORY_SECTIONS.has(subsection)
}

type InventoryTone = 'allow' | 'deny' | 'warn' | 'muted' | null

const normalizedInventoryValue = (value: unknown) => String(value ?? '').trim().toLowerCase().replace(/[ -]+/g, '_')
export function referenceReviewTone(value: unknown): InventoryTone {
  return ['unresolved', 'ambiguous', 'missing', 'missing_from_source', 'unverified', 'review', 'review_required', 'partial', 'source_only', 'version_unsupported'].includes(normalizedInventoryValue(value)) ? 'warn' : null
}

export function policyActionTone(value: unknown): InventoryTone {
  const action = normalizedInventoryValue(value)
  if (['accept', 'allow', 'pass', 'exempt', 'trust', 'permit'].includes(action)) return 'allow'
  if (['deny', 'drop', 'block', 'reject', 'discard'].includes(action) || action.startsWith('reset')) return 'deny'
  return null
}

export function inventoryCellTone(key: string, value: unknown, subsection: string): InventoryTone {
  if (!isFlatInventorySection(subsection)) return null
  const col = key.toLowerCase()
  const val = normalizedInventoryValue(value)
  if (POLICY_ACTION_SECTIONS.has(subsection) && ['action', 'effective_action'].includes(col)) return policyActionTone(value)
  if (interfaceDisabledCell(col, value)) return 'muted'
  if (['resolution_status', 'reference_status', 'membership_status', 'membership', 'zone_resolution'].includes(col)) return referenceReviewTone(value)
  if (col === 'extraction_status') {
    if (['parse_error', 'invalid', 'failed', 'error'].includes(val)) return 'deny'
    return ['partial', 'source_only', 'model_gap', 'unsupported', 'unknown', 'typed_with_raw_extra'].includes(val) ? 'warn' : null
  }
  if (['status', 'effective_status'].includes(col)) {
    if (['invalid', 'parse_error', 'failed', 'error'].includes(val)) return 'deny'
    return referenceReviewTone(value)
  }
  if (['unresolved_member_count', 'unresolved_reference_count', 'unresolved_count'].includes(col) && Number(value) > 0) return 'warn'
  if (['issues', 'topology_issues', 'relationship_issues'].includes(col) && Array.isArray(value) && value.length) return 'warn'
  return null
}

// Preserve visible text evidence when a user hides the underlying issue column.
export function inventoryReviewLabel(row: ReportRow, visibleColumns: readonly string[] = []): { text: string; tone: 'warn' | 'deny' } | null {
  const hidden = (keys: string[]) => !keys.some(key => visibleColumns.includes(key))
  const extraction = normalizedInventoryValue(row.extraction_status)
  const status = normalizedInventoryValue(row.status)
  if (['parse_error', 'invalid', 'failed', 'error'].includes(extraction) && hidden(['extraction_status'])
    || ['parse_error', 'invalid', 'failed', 'error'].includes(status) && hidden(['status'])) return { text: 'Invalid / failed', tone: 'deny' }
  if (['resolution_status', 'reference_status', 'membership_status', 'zone_resolution'].some(key => hidden([key]) && referenceReviewTone(row[key]) === 'warn')
    || ['unresolved_member_count', 'unresolved_reference_count', 'unresolved_count'].some(key => hidden([key]) && Number(row[key]) > 0)) return { text: 'Reference review', tone: 'warn' }
  if (['partial', 'source_only', 'model_gap', 'unsupported', 'unknown', 'typed_with_raw_extra'].includes(extraction) && hidden(['extraction_status'])) return { text: 'Coverage review', tone: 'warn' }
  if (['issues', 'topology_issues', 'relationship_issues'].some(key => hidden([key]) && Array.isArray(row[key]) && (row[key] as unknown[]).length > 0)) return { text: 'Issue', tone: 'warn' }
  return null
}

export function cellBadgeVariant(key: string, value: unknown, subsection = ''): 'allow' | 'deny' | 'warn' | 'info' | 'purple' | 'muted' | null {
  if (isInterfaceSection(subsection) || isFlatInventorySection(subsection) || value == null || typeof value === 'object') return null
  const col = key.toLowerCase()
  const val = String(value).trim().toLowerCase()
  if (!val) return null
  if (isCoverageSection(subsection) && ['status', 'extraction_status'].includes(col)) return null
  if (col === 'account_status' || col === 'mfa_summary' || col === 'certificate_status'
    || (['local_users', 'guest_users', 'administrators'].includes(subsection) && (col === 'status' || col === 'disabled'))) {
    if (val === 'expired') return 'deny'
    if (['expiring soon', 'not yet valid', 'review required'].includes(val)) return 'warn'
    if (['within validity period', 'enabled', 'enable'].includes(val)) return 'allow'
    if (['disabled', 'disable', 'unverified', 'n/a'].includes(val) || col === 'disabled' && ['yes', 'true'].includes(val)) return 'muted'
    return null
  }

  if (col === 'action' || col === 'effective_action') {
    if (val === 'accept' || val === 'allow' || val === 'pass' || val === 'exempt' || val === 'trust') return 'allow'
    if (val === 'deny' || val === 'drop' || val === 'block' || val.startsWith('reset') || val === 'reject') return 'deny'
    if (val === 'alert' || val === 'warning' || val === 'monitor' || val === 'authenticate') return 'warn'
  }
  if (col === 'status' || col === 'effective_status' || col === 'extraction_status' || col === 'admin' || col === 'ap_scan') {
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
  if (isInterfaceSection(subsection)) {
    const accent = interfaceRowAccent(row)
    return accent ? `row-interface-${accent}` : ''
  }
  if (isFlatInventorySection(subsection)) return ''
  if (isCoverageSection(subsection) || ['local_users', 'guest_users', 'administrators'].includes(subsection)) return ''
  const status = String(row.effective_status ?? row.status ?? '').trim().toLowerCase()
  const admin = String(row.admin ?? '').trim().toLowerCase()
  const disabled = String(row.disabled ?? '').trim().toLowerCase()
  const action = String(row.effective_action ?? row.action ?? '').trim().toLowerCase()
  const extraction = String(row.extraction_status ?? '').trim().toUpperCase()

  if (status === 'disable' || status === 'disabled' || admin === 'disable' || admin === 'disabled' || (row.status === false || disabled === 'yes' || row.disabled === true)) {
    return 'row-danger'
  }
  if (action === 'deny' || action === 'drop' || action === 'block' || action.startsWith('reset')) {
    return 'row-danger'
  }
  if ((Array.isArray(row.issues) && row.issues.length > 0) || extraction === 'PARTIAL' || extraction === 'SOURCE_ONLY') {
    return 'row-warn'
  }
  if (action === 'accept' || action === 'allow' || action === 'pass' || action === 'exempt') {
    return 'row-success'
  }
  return ''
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
