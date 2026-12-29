import { asRows } from '../reportFormatting'

export type SdwanTableRow = Record<string, unknown> & {
  detailRow?: Record<string, unknown>
}

export type SdwanColumn = {
  key: string
  label: string
  optional?: boolean
}

export const ZONE_COLUMNS: SdwanColumn[] = [
  { key: 'zone', label: 'Zone' },
  { key: 'seq', label: 'ID' },
  { key: 'interface', label: 'Interface' },
  { key: 'link_type', label: 'Type' },
  { key: 'gateway', label: 'Gateway' },
  { key: 'vpn_underlay', label: 'Underlay' },
  { key: 'cost', label: 'Cost', optional: true },
  { key: 'priority', label: 'Priority', optional: true },
  { key: 'weight', label: 'Weight', optional: true },
  { key: 'membership', label: 'Resolution', optional: true },
  { key: 'physical_interfaces', label: 'Physical interfaces', optional: true },
  { key: 'addressing_mode', label: 'Addressing mode', optional: true },
  { key: 'interface_resolution', label: 'Interface resolution', optional: true },
  { key: 'interface_alias', label: 'Interface alias', optional: true },
  { key: 'source_ip', label: 'Source IP', optional: true },
  { key: 'gateway6', label: 'IPv6 gateway', optional: true },
  { key: 'source6', label: 'IPv6 source', optional: true },
  { key: 'preferred_source', label: 'Preferred source', optional: true },
  { key: 'priority6', label: 'IPv6 priority', optional: true },
  { key: 'transport_group', label: 'Transport group', optional: true },
  { key: 'estimated_upstream_bandwidth', label: 'Upload (kbps)', optional: true },
  { key: 'estimated_downstream_bandwidth', label: 'Download (kbps)', optional: true },
  { key: 'volume_ratio', label: 'Volume ratio', optional: true },
  { key: 'spillover_threshold', label: 'Spillover (kbps)', optional: true },
  { key: 'ingress_spillover_threshold', label: 'Ingress spillover (kbps)', optional: true },
  { key: 'status', label: 'Status', optional: true },
]

export const RULE_COLUMNS: SdwanColumn[] = [
  { key: 'source_order', label: 'Order' },
  { key: 'id', label: 'ID' },
  { key: 'name', label: 'Name' },
  { key: 'source', label: 'Source' },
  { key: 'destination', label: 'Destination' },
  { key: 'criteria', label: 'Strategy' },
  { key: 'load_balance', label: 'Load balance' },
  { key: 'mode_origin', label: 'Mode origin', optional: true },
  { key: 'hash_mode', label: 'Hash algorithm', optional: true },
  { key: 'link_cost_factor', label: 'Link cost factor', optional: true },
  { key: 'link_cost_threshold', label: 'Link cost threshold', optional: true },
  { key: 'sla_compare_method', label: 'SLA comparison', optional: true },
  { key: 'hold_down_time', label: 'Hold-down time', optional: true },
  { key: 'internet_service', label: 'Internet service', optional: true },
  { key: 'application_ids', label: 'Application IDs', optional: true },
  { key: 'addr_mode', label: 'Address family', optional: true },
  { key: 'src_negate', label: 'Source negate', optional: true },
  { key: 'dst_negate', label: 'Destination negate', optional: true },
  { key: 'source_port', label: 'Source port', optional: true },
  { key: 'tie_break', label: 'Tie break', optional: true },
  { key: 'sla_stickiness', label: 'SLA stickiness', optional: true },
  { key: 'use_shortcut_sla', label: 'Shortcut SLA', optional: true },
  { key: 'members', label: 'Members / zones' },
  { key: 'sla', label: 'SLA' },
  { key: 'port', label: 'Port', optional: true },
  { key: 'protocol', label: 'Protocol', optional: true },
  { key: 'status', label: 'Status', optional: true },
]

export const SLA_COLUMNS: SdwanColumn[] = [
  { key: 'name', label: 'Name' },
  { key: 'server', label: 'Probe server' },
  { key: 'protocol', label: 'Protocol' },
  { key: 'interval', label: 'Interval (ms)' },
  { key: 'probe_timeout', label: 'Timeout (ms)' },
  { key: 'failtime', label: 'Failure threshold', optional: true },
  { key: 'recoverytime', label: 'Recovery threshold' },
  { key: 'update_static_route', label: 'Update static route', optional: true },
  { key: 'probe_packets', label: 'Probe packets', optional: true },
  { key: 'detect_mode', label: 'Detection mode', optional: true },
  { key: 'source_ip', label: 'Source IP', optional: true },
  { key: 'members', label: 'Monitored interfaces' },
  { key: 'latency', label: 'Latency threshold (ms)', optional: true },
  { key: 'jitter', label: 'Jitter threshold (ms)', optional: true },
  { key: 'packetloss', label: 'Packet loss threshold (%)', optional: true },
  { key: 'target_ids', label: 'SLA targets' },
  { key: 'selected_by', label: 'Referencing rules' },
]

export function strOrDash(value: unknown): string {
  if (value == null || value === '') return '—'
  if (Array.isArray(value)) {
    const items = value.map((item) => String(item ?? '').trim()).filter(Boolean)
    return items.length ? items.join(', ') : '—'
  }
  return String(value)
}

export function titleStatus(value: unknown, fallback = '—'): string {
  const raw = String(value ?? '').trim()
  if (!raw) return fallback
  const lower = raw.toLowerCase()
  if (lower === 'enable' || lower === 'enabled') return 'Enable'
  if (lower === 'disable' || lower === 'disabled') return 'Disable'
  return raw
}

function formatProtocol(value: unknown): string {
  if (value == null || value === '') return '—'
  const raw = String(value).trim()
  const map: Record<string, string> = { '6': 'TCP', '17': 'UDP', '1': 'ICMP' }
  return map[raw] ?? raw
}

function formatPortRange(startPort: unknown, endPort: unknown): string {
  const s = startPort == null || startPort === '' ? '' : String(startPort)
  const e = endPort == null || endPort === '' ? '' : String(endPort)
  if (s && e && s !== e) return `${s}-${e}`
  if (s) return s
  if (e) return e
  return '—'
}

function formatCriteria(rule: Record<string, unknown>): string {
  // Older saved reports may contain only the source mode.
  const mode = String(rule.mode ?? '').trim()
  const labels: Record<string, string> = {
    manual: 'Manual', priority: 'Best Quality', sla: 'Lowest Cost (SLA)',
    'load-balance': 'Maximize Bandwidth (legacy)',
  }
  return strOrDash(rule.steering_strategy ?? (labels[mode] ?? (mode || null)))
}

// Consume backend-resolved defaults; never infer membership from zone count.
export function resolveSdwanMembership(entry: Record<string, unknown>) {
  const zones = asRows(entry.zones)
  const members = asRows(entry.members)
  const byName = new Map<string, number[]>()
  zones.forEach((zone, index) => {
    const name = typeof zone.name === 'string' ? zone.name : ''
    if (name) byName.set(name, [...(byName.get(name) ?? []), index])
  })
  const memberships = members.map(member => {
    const explicit = typeof member.zone === 'string' ? member.zone : ''
    const effective = typeof member.effective_zone === 'string' ? member.effective_zone : ''
    const name = effective || explicit
    const matches = byName.get(name) ?? []
    const status = matches.length === 1
      ? (member.zone_resolution === 'Default' ? 'Default' : 'Explicit')
      : matches.length ? 'Ambiguous' : name ? 'Unresolved'
      : String(member.zone_resolution ?? 'Not reported')
    return { member, name, status, zoneIndex: matches.length === 1 ? matches[0] : null }
  })
  return { zones, memberships }
}

export function formatIpCidr(value: unknown): string {
  if (value == null || value === '') return '—'
  const text = String(value).trim()
  if (!text) return '—'
  const parts = text.split(/\s+/)
  if (parts.length === 2 && /^\d{1,3}(\.\d{1,3}){3}$/.test(parts[0]) && /^\d{1,3}(\.\d{1,3}){3}$/.test(parts[1])) {
    const octets = parts[1].split('.').map(Number)
    if (octets.every(o => o >= 0 && o <= 255)) {
      const bits = octets.map(o => o.toString(2).padStart(8, '0')).join('')
      if (/^1*0*$/.test(bits)) return `${parts[0]}/${bits.indexOf('0') === -1 ? 32 : bits.indexOf('0')}`
    }
  }
  return text
}

function formatInterfaceType(linkType: unknown, addressingMode: unknown): string {
  const rawType = String(linkType ?? '').trim()
  const lower = rawType.toLowerCase()
  const baseLabels: Record<string, string> = {
    physical: 'Physical', vlan: 'VLAN', aggregate: 'Aggregate', redundant: 'Redundant',
    tunnel: 'IPsec', ipsec: 'IPsec', loopback: 'Loopback', switch: 'Switch', 'hard-switch': 'Switch',
    'software-switch': 'Software switch', 'vap-switch': 'VAP switch', 'wl-mesh': 'Mesh', 'emac-vlan': 'EMAC VLAN',
  }
  const base = baseLabels[lower] ?? (rawType || '—')
  if (base === 'IPsec' || base === '—') return base
  const modeLower = String(addressingMode ?? '').trim().toLowerCase()
  const modeLabel = modeLower === 'pppoe' ? 'PPPoE' : modeLower === 'dhcp' ? 'DHCP' : ''
  return modeLabel && modeLabel.toLowerCase() !== base.toLowerCase() ? `${base} / ${modeLabel}` : base
}

function formatRuleLabel(rule: Record<string, unknown>): string {
  const name = typeof rule.name === 'string' ? rule.name.trim() : ''
  const id = rule.id != null ? String(rule.id) : ''
  if (name && id) return `${name} (#${id})`
  return name || (id ? `#${id}` : '—')
}

export function buildZoneMemberRows(entry: Record<string, unknown>): SdwanTableRow[] {
  const { memberships } = resolveSdwanMembership(entry)
  // Empty zones stay in Topology so Members count matches the rendered rows.
  return memberships.map(({ member, name, status, zoneIndex }) => ({
    zone: name || 'Not reported',
    seq: member.seq_num != null ? Number(member.seq_num) : '—',
    interface: strOrDash(member.interface),
    gateway: strOrDash(member.gateway),
    ...Object.fromEntries(['vpn_underlay', 'weight', 'physical_interfaces', 'addressing_mode', 'interface_resolution', 'interface_alias', 'estimated_upstream_bandwidth', 'estimated_downstream_bandwidth', 'volume_ratio', 'spillover_threshold', 'ingress_spillover_threshold', 'gateway6', 'source6', 'preferred_source', 'priority6', 'transport_group'].map(key => [key, strOrDash(member[key])])),
    link_type: formatInterfaceType(member.link_type, member.addressing_mode),
    source_ip: strOrDash(member.source),
    cost: member.cost != null ? Number(member.cost) : '—',
    priority: member.priority != null ? Number(member.priority) : '—',
    status: titleStatus(member.status),
    membership: status,
    detailRow: { ...member, vdom: entry.vdom, display_name: strOrDash(member.interface),
      membership_status: status, ...(zoneIndex !== null ? { resolved_zone: name } : {}) },
  }))
}

// Resolve labels only within the owning SD-WAN entry, retaining source order.
function memberLabeler(entry: Record<string, unknown>) {
  const byId = new Map<string, Record<string, unknown>[]>()
  for (const member of asRows(entry.members)) {
    if (member.seq_num == null || member.seq_num === '') continue
    const id = String(member.seq_num)
    const matches = byId.get(id) ?? []
    matches.push(member)
    byId.set(id, matches)
  }
  return (value: unknown): string => {
    if (!Array.isArray(value)) return ''
    return value.map(raw => {
      const id = String(raw)
      const matches = byId.get(id) ?? []
      if (matches.length > 1) return `#${id} (ambiguous)`
      const name = matches[0]?.interface
      return typeof name === 'string' && name.trim()
        ? `${name} (#${id})`
        : `#${id} (unresolved)`
    }).join(', ')
  }
}

export function buildRuleRows(entry: Record<string, unknown>): SdwanTableRow[] {
  const labelMembers = memberLabeler(entry)
  return asRows(entry.services).map((rule, index) => {
    const priorityMembers = Array.isArray(rule.resolved_members) ? rule.resolved_members.map(String).join(', ') : labelMembers(rule.priority_members)
    const priorityZones = Array.isArray(rule.priority_zone)
      ? rule.priority_zone.map(String).filter(Boolean).join(', ')
      : ''
    const slaTargets = asRows(rule.sla)
    return {
      source_order: rule.source_order ?? index + 1,
      id: rule.id != null ? Number(rule.id) : '—',
      name: strOrDash(rule.name),
      source: [strOrDash(rule.src), strOrDash(rule.src6)].filter(v => v !== '—').join(' | ') || '—',
      destination: [strOrDash(rule.dst), strOrDash(rule.dst6), strOrDash(rule.internet_service_name)].filter(v => v !== '—').join(' | ') || '—',
      criteria: formatCriteria(rule) + (rule.mode_origin === 'Documented default' ? ' (default)' : ''),
      load_balance: titleStatus(rule.load_balance),
      mode_origin: strOrDash(rule.mode_origin),
      ...Object.fromEntries(['hash_mode', 'link_cost_factor', 'link_cost_threshold', 'sla_compare_method', 'hold_down_time', 'internet_service', 'use_shortcut_sla', 'addr_mode', 'src_negate', 'dst_negate', 'tie_break', 'sla_stickiness'].map(key => [key, strOrDash(rule[key])])),
      application_ids: strOrDash(rule.internet_service_app_ctrl),
      source_port: formatPortRange(rule.start_src_port, rule.end_src_port),
      members: [priorityMembers, priorityZones ? `Zones: ${priorityZones}` : ''].filter(Boolean).join(' | ') || '—',
      sla: slaTargets.length
        ? slaTargets.map((item) => `${strOrDash(item.health_check)} #${strOrDash(item.id)}: ${strOrDash(item.resolution_status)}`).join('; ')
        : strOrDash(rule.health_check),
      port: formatPortRange(rule.start_port, rule.end_port),
      protocol: formatProtocol(rule.protocol),
      status: titleStatus(rule.status),
      detailRow: { ...rule, vdom: entry.vdom },
    }
  })
}

export function buildSlaRows(entry: Record<string, unknown>): SdwanTableRow[] {
  const rules = asRows(entry.services)
  const labelMembers = memberLabeler(entry)
  return asRows(entry.health_checks).map((hc) => {
    const slaList = asRows(hc.sla)
    const firstSla = slaList.length === 1 ? slaList[0] : {}
    const sysDns = String(hc.system_dns ?? '').trim().toLowerCase() === 'enable'
    const server = sysDns ? 'System DNS' : strOrDash(hc.server)
    const protocol = hc.protocol ? String(hc.protocol).toUpperCase() : '—'
    // FortiOS Performance SLA uses member selector 0 for all participants.
    // Preserve the existing omitted-list display; never expand to live links.
    const members = !Array.isArray(hc.members) || !hc.members.length
      || (hc.members.length === 1 && String(hc.members[0]) === '0')
      ? 'All'
      : Array.isArray(hc.resolved_members) ? hc.resolved_members.map(String).join(', ') : labelMembers(hc.members)
    const latency = hc.latency_threshold ?? firstSla.latency_threshold
    const jitter = hc.jitter_threshold ?? firstSla.jitter_threshold
    const packetloss = hc.packetloss_threshold ?? firstSla.packetloss_threshold
    const targetIds = slaList.map((item) => item.id).filter((id) => id != null).map(String)
    const selectedBy = rules.flatMap((rule) => asRows(rule.sla)
      .filter((item) => String(item.health_check ?? '') === String(hc.name ?? ''))
      .map((item) => `${formatRuleLabel(rule)} → SLA #${strOrDash(item.id)}${item.resolution_status && item.resolution_status !== 'Resolved' ? ` (${item.resolution_status})` : ''}`))
    return {
      name: strOrDash(hc.name),
      server,
      protocol,
      interval: hc.interval != null ? Number(hc.interval) : '—',
      probe_timeout: hc.probe_timeout != null ? Number(hc.probe_timeout) : '—',
      recoverytime: hc.recoverytime != null ? Number(hc.recoverytime) : '—',
      failtime: strOrDash(hc.failtime),
      update_static_route: titleStatus(hc.update_static_route),
      probe_packets: strOrDash(hc.probe_packets),
      detect_mode: strOrDash(hc.detect_mode),
      source_ip: strOrDash(hc.source),
      members,
      latency: latency != null ? Number(latency) : '—',
      jitter: jitter != null ? Number(jitter) : '—',
      packetloss: packetloss != null ? Number(packetloss) : '—',
      target_ids: targetIds.length ? targetIds.join(', ') : '—',
      selected_by: selectedBy.length ? selectedBy.join('; ') : '—',
      detailRow: { ...hc, vdom: entry.vdom },
    }
  })
}

export const SLA_TARGET_COLUMNS: SdwanColumn[] = [
  { key: 'health_check', label: 'Health check' },
  { key: 'id', label: 'Target ID' },
  { key: 'latency', label: 'Latency threshold (ms)' },
  { key: 'jitter', label: 'Jitter threshold (ms)' },
  { key: 'packetloss', label: 'Packet loss threshold (%)' },
  { key: 'selected_by', label: 'Referencing rules' },
]

export function buildSlaTargetRows(entry: Record<string, unknown>): SdwanTableRow[] {
  const rules = asRows(entry.services)
  return asRows(entry.health_checks).flatMap(hc => asRows(hc.sla).map(target => ({
    health_check: strOrDash(hc.name), id: strOrDash(target.id),
    latency: strOrDash(target.latency_threshold), jitter: strOrDash(target.jitter_threshold),
    packetloss: strOrDash(target.packetloss_threshold),
    selected_by: rules.filter(rule => asRows(rule.sla).some(ref =>
      ref.health_check === hc.name && ref.id === target.id && ref.resolution_status === 'Resolved'
    )).map(rule => formatRuleLabel(rule)).join(', ') || '—',
    detailRow: { ...target, health_check: hc.name, vdom: entry.vdom },
  })))
}

export const TOPOLOGY_COLUMNS: SdwanColumn[] = [
  { key: 'name', label: 'Name' },
  { key: 'kind', label: 'Type' },
  { key: 'relationship', label: 'Relationship' },
  { key: 'ip', label: 'IP / prefix' },
  { key: 'gateway', label: 'Gateway' },
  { key: 'vlan_id', label: 'VLAN ID', optional: true },
  { key: 'addressing_mode', label: 'Addressing mode', optional: true },
  { key: 'resolution', label: 'Resolution', optional: true },
  { key: 'evidence', label: 'Evidence', optional: true },
  { key: 'vdom', label: 'VDOM', optional: true },
]

const NON_CONNECTIVITY_TOPOLOGY_KINDS = new Set([
  'Rule',
  'Health check',
  'Reference',
  'Member reference',
  'Zone reference',
  'SLA target reference',
  'SLA target',
  'Member selector',
])

export function buildSdwanTopologyRows(entry: Record<string, unknown>): SdwanTableRow[] {
  return asRows(entry.topology_rows).map(row => row.ip ? { ...row, ip: formatIpCidr(row.ip) } : row)
}

/** Keep SD-WAN Topology focused on network connectivity (zones, members, underlays, parents). */
export function groupSdwanTopologyRows(source: SdwanTableRow[]): SdwanTableRow[] {
  const connectivity = source.filter(row => !NON_CONNECTIVITY_TOPOLOGY_KINDS.has(String(row.kind ?? '')))
  const validIds = new Set(connectivity.map(row => String(row.id)))
  const children = new Map<string, SdwanTableRow[]>()
  for (const row of connectivity) {
    const rawParent = String(row.parent_id ?? '')
    const parent = rawParent && validIds.has(rawParent) ? rawParent : ''
    const items = children.get(parent) ?? []
    items.push({ ...row, parent_id: parent || null })
    children.set(parent, items)
  }
  const result: SdwanTableRow[] = []
  const visited = new Set<string>()
  const walk = (parent: string, depth: number) => {
    for (const row of children.get(parent) ?? []) {
      const id = String(row.id)
      if (visited.has(id)) continue
      visited.add(id)
      result.push({ ...row, depth, child_count: children.get(id)?.length ?? 0 })
      walk(id, depth + 1)
    }
  }
  walk('', 0)
  return result
}
