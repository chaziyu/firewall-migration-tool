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

export function cellBadgeVariant(key: string, value: unknown, subsection = ''): 'allow' | 'deny' | 'warn' | 'info' | 'purple' | 'muted' | null {
  if (value == null || typeof value === 'object') return null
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
  if (isCoverageSection(subsection) || ['local_users', 'guest_users', 'administrators'].includes(subsection)) return ''
  const status = String(row.effective_status ?? row.status ?? '').trim().toLowerCase()
  const admin = String(row.admin ?? '').trim().toLowerCase()
  const disabled = String(row.disabled ?? '').trim().toLowerCase()
  const action = String(row.effective_action ?? row.action ?? '').trim().toLowerCase()
  const kind = String(row.kind ?? row.type ?? '').trim().toLowerCase()
  const extraction = String(row.extraction_status ?? '').trim().toUpperCase()

  const topologyWarning = subsection === 'interface_topology'
    && ((Array.isArray(row.topology_issues) && row.topology_issues.length > 0) || (Array.isArray(row.issues) && row.issues.length > 0))
  if (topologyWarning) return 'row-warn'
  if (status === 'disable' || status === 'disabled' || admin === 'disable' || admin === 'disabled' || (subsection !== 'interface_topology' && (row.status === false || disabled === 'yes' || row.disabled === true))) {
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
