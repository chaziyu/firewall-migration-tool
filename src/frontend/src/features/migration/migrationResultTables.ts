import type { UnifiedResultItem } from './adapters/contracts'

export type ResultTableColumn = {
  key: string
  label: string
  mono?: boolean
  badge?: 'action' | 'status'
}

export type ResultTableRow = {
  id: string
  cells: Record<string, string>
  searchText: string
}

export type ResultSectionTable = {
  category: string
  count: number
  columns: ResultTableColumn[]
  rows: ResultTableRow[]
}

const SECTION_ORDER = [
  'Interfaces & Zones',
  'Objects',
  'Services',
  'Policies',
  'NAT',
  'Routing',
  'VPN',
  'Schedules',
  'Security Profiles',
  'Authentication',
  'System',
]

const IGNORED_SUMMARY_KEYS = new Set([
  'source_kind',
  'source_name',
  'source_object_type',
  'source_policy_id',
  'source_vdom',
  'source_scope',
  'status',
  'target_name',
  'target_vsys',
  'target_vdom',
  'target_scope',
  'warnings',
  'source_contributors',
])

function formatScalarOrList(raw: unknown): string {
  if (raw === null || raw === undefined) return ''
  if (typeof raw === 'boolean') return raw ? 'Yes' : 'No'
  if (typeof raw === 'number') return String(raw)
  if (typeof raw === 'string') return raw.trim()
  if (Array.isArray(raw)) {
    const parts = raw
      .map((entry) => {
        if (entry === null || entry === undefined) return ''
        if (typeof entry === 'object') {
          const rec = entry as Record<string, unknown>
          return String(rec.ip ?? rec.cidr ?? rec.name ?? rec.target_name ?? rec.source_name ?? JSON.stringify(rec))
        }
        return String(entry).trim()
      })
      .filter(Boolean)
    if (parts.length === 0) return ''
    if (parts.length <= 6) return parts.join(', ')
    return `${parts.slice(0, 6).join(', ')} (+${parts.length - 6} more)`
  }
  if (typeof raw === 'object') {
    const rec = raw as Record<string, unknown>
    const entries = Object.entries(rec)
      .filter(([, val]) => val !== null && val !== undefined && String(val).trim() !== '')
      .slice(0, 4)
      .map(([k, val]) => `${k}: ${formatScalarOrList(val)}`)
    return entries.join(', ')
  }
  return String(raw)
}

function pickValue(attrs: Record<string, unknown> | undefined, keys: string[]): string {
  if (!attrs) return ''
  for (const key of keys) {
    if (!(key in attrs)) continue
    const formatted = formatScalarOrList(attrs[key])
    if (formatted) return formatted
  }
  return ''
}

function itemScopeText(item: UnifiedResultItem): string {
  const attrs = item.attributes
  return (
    pickValue(attrs, ['target_vsys', 'target_vdom', 'target_scope', 'vsys', 'vdom'])
    || item.scope
    || '—'
  )
}

function buildInterfacesRow(item: UnifiedResultItem): Record<string, string> {
  const attrs = item.attributes
  const familyLower = item.family.toLowerCase()
  const inferredType = familyLower.includes('zone')
    ? 'Zone'
    : familyLower.includes('vlan')
      ? 'VLAN'
      : familyLower.includes('loopback')
        ? 'Loopback'
        : familyLower.includes('aggregate')
          ? 'Aggregate'
          : 'Interface'
  const typeText = pickValue(attrs, ['interface_family', 'type', 'mode']) || inferredType
  const ipOrMembers = pickValue(attrs, ['ipv4_addresses', 'ip_addresses', 'ip', 'ip_address', 'cidr', 'subnet', 'interfaces', 'aggregate_members', 'members']) || '—'
  const zoneOrScope = pickValue(attrs, ['zone', 'target_zone', 'security_zone', 'nameif', 'management_profile', 'tag']) || item.scope || '—'
  const vrOrRouter = pickValue(attrs, ['virtual_router', 'routing_table', 'target_vdom', 'target_vsys', 'target_scope']) || '—'
  return {
    source: item.sourceName,
    target: item.targetName,
    type: typeText,
    ip_members: ipOrMembers,
    zone_scope: zoneOrScope,
    vr_router: vrOrRouter,
    action: item.disposition,
  }
}

function buildAddressesRow(item: UnifiedResultItem): Record<string, string> {
  const attrs = item.attributes
  const isGroup = item.family.toLowerCase().includes('group')
  const typeText = pickValue(attrs, ['address_type', 'type', 'object_type']) || (isGroup ? 'group' : 'address')
  const valueOrMembers = pickValue(attrs, ['value', 'cidr', 'ip_netmask', 'subnet', 'fqdn', 'range', 'ip_range', 'members', 'static_members']) || '—'
  return {
    target: item.targetName,
    source: item.sourceName,
    type: typeText,
    value_members: valueOrMembers,
    scope: itemScopeText(item),
  }
}

function buildServicesRow(item: UnifiedResultItem): Record<string, string> {
  const attrs = item.attributes
  const isGroup = item.family.toLowerCase().includes('group')
  const protocol = pickValue(attrs, ['protocol', 'proto']) || (isGroup ? 'group' : '—')
  const portOrMembers = pickValue(attrs, ['destination_port', 'port', 'ports', 'tcp_portrange', 'udp_portrange', 'members']) || '—'
  return {
    target: item.targetName,
    source: item.sourceName,
    protocol,
    port_members: portOrMembers,
    scope: itemScopeText(item),
  }
}

function buildSecurityPolicyRow(item: UnifiedResultItem): Record<string, string> {
  const attrs = item.attributes
  const logEnd = pickValue(attrs, ['log_end'])
  const logStart = pickValue(attrs, ['log_start'])
  const logGeneric = pickValue(attrs, ['logtraffic', 'log', 'logging'])
  const logText = logGeneric || (logEnd === 'Yes' && logStart === 'Yes' ? 'Session Start & End' : logEnd === 'Yes' ? 'Session End' : logStart === 'Yes' ? 'Session Start' : logEnd === 'No' && logStart === 'No' ? 'No' : '—')

  const srcNeg = attrs?.negate_source === true ? ' (negated)' : ''
  const dstNeg = attrs?.negate_destination === true ? ' (negated)' : ''
  const sourceAddr = (pickValue(attrs, ['sources', 'source', 'source_addresses', 'srcaddr']) || 'Not specified') + srcNeg
  const destAddr = (pickValue(attrs, ['destinations', 'destination', 'destination_addresses', 'dstaddr']) || 'Not specified') + dstNeg

  return {
    rule: item.targetName,
    from_zone: pickValue(attrs, ['from_zones', 'from', 'source_zones', 'srcintf']) || 'Not specified',
    source_addr: sourceAddr,
    to_zone: pickValue(attrs, ['to_zones', 'to', 'destination_zones', 'dstintf']) || 'Not specified',
    dest_addr: destAddr,
    service: pickValue(attrs, ['services', 'service', 'applications']) || 'Not specified',
    action: pickValue(attrs, ['action']) || 'Not specified',
    state: attrs?.disabled === true ? 'Disabled' : attrs?.disabled === false ? 'Enabled' : pickValue(attrs, ['status', 'enabled']) || 'Not specified',
    schedule: pickValue(attrs, ['schedule']) || '—',
    source_id: pickValue(attrs, ['source_policy_id', 'source_rule_id']) || '—',
    log: logText,
  }
}

function buildNatRow(item: UnifiedResultItem): Record<string, string> {
  const attrs = item.attributes
  const origSrc = pickValue(attrs, ['source_addresses', 'original_source', 'sources', 'src'])
  const origDst = pickValue(attrs, ['destination_addresses', 'original_destination', 'destinations', 'dst'])
  const origSvc = pickValue(attrs, ['service', 'original_service'])
  const original = [origSrc && `Src: ${origSrc}`, origDst && `Dst: ${origDst}`, origSvc && `Svc: ${origSvc}`]
    .filter(Boolean)
    .join(' · ') || '—'

  const interfaceNat = attrs?.source_interface_address === true
  const noSourceNat = attrs?.no_source_translation === true
  const egress = pickValue(attrs, ['translation_interface', 'to_interface'])
  const transSrc = noSourceNat ? 'No translation' : interfaceNat ? `Interface IP${egress ? ` (${egress})` : ''}` : pickValue(attrs, ['translated_addresses', 'translated_source'])
  const transDst = pickValue(attrs, ['destination_translated_address', 'translated_destination'])
  const transPort = pickValue(attrs, ['destination_translated_port', 'translated_port'])
  const translated = [
    transSrc && (!noSourceNat || (!transDst && !transPort)) && `Src: ${transSrc}`,
    transDst && `Dst: ${transDst}${transPort ? `:${transPort}` : ''}`,
    !transDst && transPort && `Port: ${transPort}`,
  ]
    .filter(Boolean)
    .join(' · ') || '—'

  const fromZ = pickValue(attrs, ['from_zones', 'from', 'srcintf'])
  const toZ = pickValue(attrs, ['to_zones', 'to', 'to_interface', 'dstintf'])
  const zones = fromZ && toZ ? `${fromZ} → ${toZ}` : (fromZ || toZ || '—')

  return {
    rule: item.targetName,
    type: transDst || transPort ? (transSrc && !noSourceNat ? 'SNAT + DNAT' : 'DNAT') : noSourceNat ? 'No SNAT' : interfaceNat ? 'Interface SNAT' : pickValue(attrs, ['source_translation_type', 'nat_type', 'type']) || 'NAT',
    source_id: pickValue(attrs, ['source_policy_id', 'source_rule_id']) || '—',
    original,
    translated,
    zones,
  }
}

function buildRoutingRow(item: UnifiedResultItem): Record<string, string> {
  const attrs = item.attributes
  return {
    destination: pickValue(attrs, ['destination', 'dst', 'prefix', 'network']) || item.targetName,
    nexthop: pickValue(attrs, ['nexthop', 'next_hop', 'gateway']) || '—',
    interface: pickValue(attrs, ['interface', 'device', 'egress_interface']) || '—',
    vr_table: pickValue(attrs, ['virtual_router', 'routing_table', 'vrf', 'target_vdom', 'target_vsys']) || '—',
    metric: pickValue(attrs, ['admin_distance', 'distance', 'metric', 'priority']) || '—',
  }
}

function buildDefaultRow(item: UnifiedResultItem): Record<string, string> {
  const attrs = item.attributes
  const summaryParts: string[] = []
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (IGNORED_SUMMARY_KEYS.has(key)) continue
      const formatted = formatScalarOrList(val)
      if (!formatted) continue
      summaryParts.push(`${key.replaceAll('_', ' ')}: ${formatted}`)
      if (summaryParts.length >= 4) break
    }
  }
  const summary = summaryParts.join(' · ') || item.detail || (item.scope ? `Scope: ${item.scope}` : '—')
  return {
    category: item.family.replaceAll('_', ' '),
    source: item.sourceName,
    target: item.targetName,
    action: item.disposition,
    summary,
  }
}

function sectionSchema(category: string): {
  columns: ResultTableColumn[]
  mapRow: (item: UnifiedResultItem) => Record<string, string>
} {
  if (category === 'Interfaces & Zones') {
    return {
      columns: [
        { key: 'source', label: 'Source', mono: true },
        { key: 'target', label: 'Target', mono: true },
        { key: 'type', label: 'Type' },
        { key: 'ip_members', label: 'IP / Members', mono: true },
        { key: 'zone_scope', label: 'Zone / Scope' },
        { key: 'vr_router', label: 'VR / Router' },
        { key: 'action', label: 'Action', badge: 'status' },
      ],
      mapRow: buildInterfacesRow,
    }
  }
  if (category === 'Objects') {
    return {
      columns: [
        { key: 'target', label: 'Target Name', mono: true },
        { key: 'source', label: 'Source Name', mono: true },
        { key: 'type', label: 'Type' },
        { key: 'value_members', label: 'Value / Members', mono: true },
        { key: 'scope', label: 'Scope' },
      ],
      mapRow: buildAddressesRow,
    }
  }
  if (category === 'Services') {
    return {
      columns: [
        { key: 'target', label: 'Target Name', mono: true },
        { key: 'source', label: 'Source Name', mono: true },
        { key: 'protocol', label: 'Protocol' },
        { key: 'port_members', label: 'Port / Members', mono: true },
        { key: 'scope', label: 'Scope' },
      ],
      mapRow: buildServicesRow,
    }
  }
  if (category === 'Policies') {
    return {
      columns: [
        { key: 'rule', label: 'Rule Name', mono: true },
        { key: 'from_zone', label: 'From Zone' },
        { key: 'source_addr', label: 'Source', mono: true },
        { key: 'to_zone', label: 'To Zone' },
        { key: 'dest_addr', label: 'Destination', mono: true },
        { key: 'service', label: 'Service', mono: true },
        { key: 'action', label: 'Action', badge: 'action' },
        { key: 'state', label: 'State' },
        { key: 'schedule', label: 'Schedule' },
        { key: 'source_id', label: 'Source ID' },
        { key: 'log', label: 'Log' },
      ],
      mapRow: buildSecurityPolicyRow,
    }
  }
  if (category === 'NAT') {
    return {
      columns: [
        { key: 'rule', label: 'Rule Name', mono: true },
        { key: 'type', label: 'Type' },
        { key: 'source_id', label: 'Source ID' },
        { key: 'original', label: 'Original', mono: true },
        { key: 'translated', label: 'Translated', mono: true },
        { key: 'zones', label: 'Zones' },
      ],
      mapRow: buildNatRow,
    }
  }
  if (category === 'Routing') {
    return {
      columns: [
        { key: 'destination', label: 'Destination', mono: true },
        { key: 'nexthop', label: 'Next Hop', mono: true },
        { key: 'interface', label: 'Interface', mono: true },
        { key: 'vr_table', label: 'VR / Table' },
        { key: 'metric', label: 'Metric / Distance', mono: true },
      ],
      mapRow: buildRoutingRow,
    }
  }
  return {
    columns: [
      { key: 'category', label: 'Category' },
      { key: 'source', label: 'Source Name', mono: true },
      { key: 'target', label: 'Target Name', mono: true },
      { key: 'action', label: 'Action', badge: 'status' },
      { key: 'summary', label: 'Summary' },
    ],
    mapRow: buildDefaultRow,
  }
}

export function buildConvertedSectionTables(items: UnifiedResultItem[]): ResultSectionTable[] {
  const byCategory = new Map<string, UnifiedResultItem[]>()
  for (const item of items) {
    const list = byCategory.get(item.category) ?? []
    list.push(item)
    byCategory.set(item.category, list)
  }

  const orderedCategories = [
    ...SECTION_ORDER.filter((cat) => byCategory.has(cat)),
    ...[...byCategory.keys()].filter((cat) => !SECTION_ORDER.includes(cat)).sort((a, b) => a.localeCompare(b)),
  ]

  return orderedCategories.map((category) => {
    const groupItems = byCategory.get(category) ?? []
    const { columns, mapRow } = sectionSchema(category)
    const rows: ResultTableRow[] = groupItems.map((item, idx) => {
      const cells = mapRow(item)
      const searchText = [
        category,
        item.family,
        item.scope ?? '',
        ...Object.values(cells),
      ].join(' ').toLowerCase()
      return {
        id: `${category}-${item.sourceName}-${idx}`,
        cells,
        searchText,
      }
    })
    return {
      category,
      count: rows.length,
      columns,
      rows,
    }
  })
}
