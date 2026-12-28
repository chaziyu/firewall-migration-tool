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

/** Structural presence, not truthiness. Zero and false are reported values. */
export function hasReportedValue(value: unknown): boolean {
  if (value == null) return false
  if (typeof value === 'string') return value.trim().length > 0
  if (Array.isArray(value)) return value.some(hasReportedValue)
  if (typeof value === 'object') return Object.values(value).some(hasReportedValue)
  return true
}

export function hasInventoryContent(value: unknown): boolean {
  if (value != null && typeof value === 'object' && !Array.isArray(value)) {
    return Object.entries(value).some(([key, item]) => key !== 'Source section' && hasReportedValue(item))
  }
  return hasReportedValue(value)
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
  if (value === '') return '—'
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
  EXTRACTED: 'Extracted', TYPED: 'Extracted', COMPLETE: 'Extracted',
  TYPED_WITH_RAW_EXTRA: 'Extracted + Extra', PARTIAL: 'Partial',
  EXTRACTED_WITH_EXTRA: 'Extracted + Extra', EMPTY: 'Empty', EXCLUDED: 'Excluded',
  SOURCE_ONLY: 'Source Only', MODEL_GAP: 'Extraction Gap', MIXED: 'Mixed',
  EMPTY_SECTION: 'Empty', NOT_PRESENT: 'Not Present', UNSUPPORTED: 'Unsupported', UNKNOWN: 'Unknown',
  IGNORED: 'Ignored', PARSE_ERROR: 'Parse Error', UNAVAILABLE: 'Unavailable', 'CONFIRMED EMPTY': 'Empty',
}

export function coverageStatusId(row: ReportRow): string {
  const status = String(row.extraction_status ?? row.status ?? 'UNKNOWN').trim().toUpperCase() || 'UNKNOWN'
  return ['TYPED', 'COMPLETE'].includes(status) ? 'EXTRACTED' : status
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

// Only genuine policy decisions receive action colours.
const POLICY_ACTION_SECTIONS = new Set([
  'policies', 'security_policies', 'security_rules', 'default_security_rules',
  'proxy_policies', 'auth_policies', 'local_in_policies', 'access_control_policies',
  'access_rules', 'https_inspection_rules', 'implied_rules', 'mobile_access_rules',
  'fortigate_auth_rules', 'authentication_rules', 'app_override_rules',
  'dos_policies', 'dos_rules', 'decryption_rules', 'tunnel_inspect_rules',
  'prefilter_rules', 'archived_acl_evidence', 'juniper_firewall_filters',
])
// Inventory presentation is neutral by default, including future vendor sections.

type InventoryTone = 'allow' | 'deny' | 'warn' | 'muted' | null

const normalizedInventoryValue = (value: unknown) => String(value ?? '').trim().toLowerCase().replace(/[ -]+/g, '_')
const CONFIG_STATE_FIELDS = new Set([
  'status', 'effective_status', 'account_status', 'mfa_summary', 'admin', 'admin_status', 'enabled', 'disabled',
  'ap_scan', 'rogue_ap_detection', 'mac_auth_bypass', 'eap_passthru', 'radius_timeout_overwrite',
])
const DISPLAY_STATE_LABELS: Readonly<Record<string, string>> = {
  enable: 'Enabled', enabled: 'Enabled', disable: 'Disabled', disabled: 'Disabled',
  unverified: 'Unverified', unknown: 'Unknown', not_reported: 'Not reported', not_configured: 'Not configured',
  'n/a': 'N/A', not_applicable: 'Not applicable', healthy: 'Healthy', warning: 'Warning', warn: 'Warning',
  critical: 'Critical', failed: 'Failed', error: 'Error', invalid: 'Invalid',
  expired: 'Expired', expiring_soon: 'Expiring soon', not_yet_valid: 'Not yet valid',
  within_validity_period: 'Within validity period', valid: 'Valid', review_required: 'Review required',
  up: 'Up', down: 'Down', online: 'Online', offline: 'Offline', blocked: 'Blocked',
  high: 'High', medium: 'Medium', low: 'Low', info: 'Info', informational: 'Informational',
  resolved: 'Resolved', unresolved: 'Unresolved', ambiguous: 'Ambiguous', missing: 'Missing',
  missing_from_source: 'Missing from source', partial: 'Partial', source_only: 'Source only', review: 'Review',
  version_unsupported: 'Version unsupported', unsupported: 'Unsupported',
}
const POLICY_ACTION_LABELS: Readonly<Record<string, string>> = {
  accept: 'Allow', allow: 'Allow', permit: 'Allow', pass: 'Pass', exempt: 'Exempt', trust: 'Trust',
  deny: 'Deny', drop: 'Drop', block: 'Block', reject: 'Reject', discard: 'Discard',
}
function isConfigurationStateField(key: string): boolean {
  return CONFIG_STATE_FIELDS.has(key) || key.endsWith('_status')
}

function policyStatusLabel(key: string, value: unknown, subsection: string): string | undefined {
  if (!POLICY_ACTION_SECTIONS.has(subsection) || !['enabled', 'disabled', 'inactive', 'status', 'effective_status', 'effective_state', 'nat'].includes(key)) return undefined
  const val = normalizedInventoryValue(value)
  if (key === 'nat') {
    if (['true', 'yes', '1', 'enable', 'enabled', 'on'].includes(val)) return 'On'
    if (['false', 'no', '0', 'disable', 'disabled', 'off'].includes(val)) return 'Off'
    return undefined
  }
  // Textual states are already explicit; boolean disabled/inactive fields have inverse polarity.
  if (['enable', 'enabled', 'active'].includes(val)) return 'Enabled'
  if (['disable', 'disabled', 'inactive'].includes(val)) return 'Disabled'
  if (['true', 'yes', '1', 'false', 'no', '0'].includes(val)) {
    const positive = ['true', 'yes', '1'].includes(val)
    return (['disabled', 'inactive'].includes(key) ? !positive : positive) ? 'Enabled' : 'Disabled'
  }
  return undefined
}

/** Display-only labels. Never case-fold names, CLI values or arbitrary prose. */
export function inventoryDisplayText(key: string, value: unknown, subsection = '', fallback = cellSummary(value)): string {
  const col = key.toLowerCase()
  if (value == null || typeof value === 'object') {
    if (subsection === 'automation_stitches' && col === 'actions' && Array.isArray(value)) {
      const names = value.map(item => typeof item === 'string' ? item : asRecord(item).action ?? asRecord(item).name)
      if (names.length && names.every(name => typeof name === 'string' && name.trim())) return cellSummary(names)
      return value.length ? `${value.length} ${value.length === 1 ? 'action' : 'actions'}` : '—'
    }
    return fallback
  }
  const val = normalizedInventoryValue(value)
  if (subsection === 'proxy_addresses' && col === 'type' && val === 'host_regex') return 'Host Regex Match'
  const policyState = policyStatusLabel(col, value, subsection)
  if (policyState) return policyState
  if (col === 'extraction_status' || isCoverageSection(subsection) && col === 'status') return coverageStatusLabel(value)
  if (POLICY_ACTION_SECTIONS.has(subsection) && ['action', 'effective_action'].includes(col)) return Object.hasOwn(POLICY_ACTION_LABELS, val) ? POLICY_ACTION_LABELS[val] : fallback
  if (isConfigurationStateField(col) || ['health', 'severity', 'certificate_status'].includes(col)) return Object.hasOwn(DISPLAY_STATE_LABELS, val) ? DISPLAY_STATE_LABELS[val] : fallback
  return fallback
}
export function referenceReviewTone(value: unknown): InventoryTone {
  return ['unresolved', 'ambiguous', 'missing', 'missing_from_source', 'unverified', 'review', 'review_required', 'partial', 'source_only', 'version_unsupported'].includes(normalizedInventoryValue(value)) ? 'warn' : null
}

export function policyActionTone(value: unknown): InventoryTone {
  const action = normalizedInventoryValue(value)
  if (['accept', 'allow', 'pass', 'exempt', 'trust', 'permit'].includes(action)) return 'allow'
  if (['deny', 'drop', 'block', 'reject', 'discard'].includes(action) || action.startsWith('reset')) return 'deny'
  return null
}

export function inventoryCellTone(key: string, value: unknown, subsection = ''): InventoryTone {
  if (value == null || typeof value === 'object' && !Array.isArray(value)) return null
  const col = key.toLowerCase()
  const val = normalizedInventoryValue(value)
  if (POLICY_ACTION_SECTIONS.has(subsection) && ['action', 'effective_action'].includes(col)) return policyActionTone(value)
  if (['resolution_status', 'reference_status', 'membership_status', 'membership', 'zone_resolution', 'access_profile_status', 'remote_group_status'].includes(col)) return referenceReviewTone(value)
  if (col === 'certificate_status') {
    if (val === 'expired') return 'deny'
    if (['expiring_soon', 'not_yet_valid', 'review_required'].includes(val)) return 'warn'
    return ['unknown', 'unverified', 'not_reported', 'not_configured', 'n/a', 'not_applicable'].includes(val) ? 'muted' : null
  }
  if (col === 'health') return val === 'healthy' ? 'allow' : val === 'critical' ? 'deny' : ['warning', 'warn'].includes(val) ? 'warn' : ['unknown', 'unverified', 'not_reported'].includes(val) ? 'muted' : null
  if (col === 'severity') return ['critical', 'high', 'error'].includes(val) ? 'deny' : ['medium', 'warning', 'warn'].includes(val) ? 'warn' : ['info', 'informational', 'low'].includes(val) ? 'muted' : null
  if (col === 'extraction_status' || isCoverageSection(subsection) && col === 'status') {
    if (['parse_error', 'model_gap', 'invalid', 'failed', 'error'].includes(val)) return 'deny'
    if (['not_present', 'empty_section', 'empty', 'ignored', 'excluded', 'source_only'].includes(val)) return 'muted'
    if (['typed', 'extracted', 'complete', 'typed_with_raw_extra', 'extracted_with_extra'].includes(val)) return 'allow'
    return ['partial', 'unsupported', 'unknown', 'unavailable'].includes(val) ? 'warn' : null
  }
  if (policyStatusLabel(col, value, subsection) === 'Disabled') return 'muted'
  if (interfaceDisabledCell(col, value)) return 'muted'
  if (isConfigurationStateField(col)) {
    if (['disable', 'disabled', 'unverified', 'unknown', 'not_reported', 'not_configured', 'n/a', 'not_applicable'].includes(val)) return 'muted'
    if (['invalid', 'parse_error', 'failed', 'error', 'critical'].includes(val)) return 'deny'
    if (['warning', 'warn', 'partial', 'review_required'].includes(val)) return 'warn'
    // Up/down, online/offline and ordinary configuration values are not inferred faults.
    return null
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
  if (extraction === 'model_gap' && hidden(['extraction_status'])) return { text: 'Extraction Gap', tone: 'deny' }
  if (['partial', 'unsupported', 'unknown'].includes(extraction) && hidden(['extraction_status'])) return { text: 'Coverage review', tone: 'warn' }
  if (['issues', 'topology_issues', 'relationship_issues'].some(key => hidden([key]) && Array.isArray(row[key]) && (row[key] as unknown[]).length > 0)) return { text: 'Issue', tone: 'warn' }
  return null
}

export function rowSemanticClass(row: ReportRow, subsection = ''): string {
  if (!isInterfaceSection(subsection)) return ''
  const accent = interfaceRowAccent(row)
  return accent ? `row-interface-${accent}` : ''
}

const CELL_PREVIEW_ITEMS = 100
const CELL_PREVIEW_CHARS = 4096

/** Compact readable preview; CSS limits visible lines independently of width. */
function summarizeCell(value: unknown, depth = 0): string {
  if (value == null) return '—'
  if (typeof value !== 'object') {
    const text = compactValue(value)
    return text.length > CELL_PREVIEW_CHARS ? text.slice(0, CELL_PREVIEW_CHARS - 1) + '…' : text
  }
  if (depth >= 3) return Array.isArray(value) ? `${value.length} items` : 'Details'
  if (Array.isArray(value)) {
    if (!value.length) return '(empty list)'
    const shown: string[] = []
    let length = 0, count = 0
    for (const item of value) {
      if (item === undefined) continue
      count++
      if (shown.length >= CELL_PREVIEW_ITEMS || length >= CELL_PREVIEW_CHARS) continue
      const text = summarizeCell(item, depth + 1)
      shown.push(text)
      length += text.length + 2
    }
    const remaining = count - shown.length
    return shown.length ? shown.join(', ') + (remaining > 0 ? ` +${remaining} more` : '') : '(empty list)'
  }
  const row = asRecord(value)
  for (const key of ['name', 'display_name', 'label', 'value']) {
    const item = row[key]
    if (!sensitiveKey(key, item) && (typeof item === 'string' && item.trim() || typeof item === 'number' || typeof item === 'boolean')) {
      return summarizeCell(item, depth + 1)
    }
  }
  const fields: string[] = []
  for (const [key, item] of Object.entries(row)) {
    if (sensitiveKey(key, item) || !hasReportedValue(item)) continue
    if (fields.length >= 8 || fields.join('; ').length >= CELL_PREVIEW_CHARS) {
      fields.push('…')
      break
    }
    fields.push(key.replaceAll('_', ' ') + ': ' + summarizeCell(item, depth + 1))
  }
  return fields.join('; ') || '—'
}

export function cellSummary(value: unknown): string {
  const text = summarizeCell(value)
  return text.length > CELL_PREVIEW_CHARS ? text.slice(0, CELL_PREVIEW_CHARS) + '…' : text
}

export function cellTooltip(value: unknown, summaryText: string): string {
  if (value === '') return 'Empty string in source configuration.'
  if (value == null) return 'Not reported in source configuration. No default is inferred. Open drawer for full record.'
  if (summaryText === '—' && typeof value === 'object') return 'Empty or unreported fields.'
  return summaryText
}
