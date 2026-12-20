import { asRows } from '../reportFormatting'

export type SdwanTableRow = Record<string, unknown> & {
  detailRow?: Record<string, unknown>
}

export type SdwanColumn = {
  key: string
  label: string
}

export const ZONE_COLUMNS: SdwanColumn[] = [
  { key: 'zone', label: 'Zone' },
  { key: 'seq', label: 'Seq' },
  { key: 'interface', label: 'Interface' },
  { key: 'gateway', label: 'Gateway' },
  { key: 'cost', label: 'Cost' },
  { key: 'priority', label: 'Priority' },
  { key: 'status', label: 'Configured status' },
  { key: 'membership', label: 'Zone resolution' },
]

export const RULE_COLUMNS: SdwanColumn[] = [
  { key: 'id', label: 'ID' },
  { key: 'name', label: 'Name' },
  { key: 'source', label: 'Source' },
  { key: 'destination', label: 'Destination' },
  { key: 'criteria', label: 'Criteria' },
  { key: 'members', label: 'Members / zones' },
  { key: 'sla', label: 'Performance SLA' },
  { key: 'port', label: 'Port' },
  { key: 'protocol', label: 'Protocol' },
  { key: 'status', label: 'Status' },
]

export const SLA_COLUMNS: SdwanColumn[] = [
  { key: 'name', label: 'Name' },
  { key: 'server', label: 'Detect Server' },
  { key: 'protocol', label: 'Protocol' },
  { key: 'interval', label: 'Interval (ms)' },
  { key: 'probe_timeout', label: 'Probe timeout (ms)' },
  { key: 'recoverytime', label: 'Recovery Threshold' },
  { key: 'members', label: 'Monitored interfaces' },
  { key: 'latency', label: 'Latency (ms)' },
  { key: 'jitter', label: 'Jitter (ms)' },
  { key: 'packetloss', label: 'Pkt Loss (%)' },
  { key: 'target_ids', label: 'SLA Target IDs' },
  { key: 'selected_by', label: 'Selected By Rules' },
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
  const parts: string[] = []
  const mode = String(rule.mode ?? '').trim()
  if (mode) parts.push(`Mode: ${mode.charAt(0).toUpperCase()}${mode.slice(1)}`)
  const hc = Array.isArray(rule.health_check)
    ? rule.health_check.map(String).filter(Boolean).join(', ')
    : String(rule.health_check ?? '').trim()
  if (hc) parts.push(`SLA: ${hc}`)
  const costFactor = String(rule.link_cost_factor ?? '').trim()
  if (costFactor) {
    const nice = costFactor.replace(/-/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
    parts.push(`Cost: ${nice}`)
  }
  return parts.length ? parts.join(' | ') : 'Best Quality'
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

export function buildZoneMemberRows(entry: Record<string, unknown>): SdwanTableRow[] {
  const { zones, memberships } = resolveSdwanMembership(entry)
  const rows: SdwanTableRow[] = []
  for (const [index, zone] of zones.entries()) {
    if (!memberships.some(item => item.zoneIndex === index)) {
      rows.push({ zone: strOrDash(zone.name), seq: '—', interface: '(no resolved members)', gateway: '—',
        cost: '—', priority: '—', status: '—', membership: 'No resolved members',
        detailRow: { ...zone, vdom: entry.vdom } })
    }
  }
  for (const { member, name, status, zoneIndex } of memberships) {
    rows.push({
      zone: name || 'Not reported',
      seq: member.seq_num != null ? Number(member.seq_num) : '—',
      interface: strOrDash(member.interface),
      gateway: strOrDash(member.gateway),
      cost: member.cost != null ? Number(member.cost) : '—',
      priority: member.priority != null ? Number(member.priority) : '—',
      status: titleStatus(member.status),
      membership: status,
      detailRow: { ...member, vdom: entry.vdom, display_name: strOrDash(member.interface),
        membership_status: status, ...(zoneIndex !== null ? { resolved_zone: name } : {}) },
    })
  }
  return rows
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
  return asRows(entry.services).map((rule) => {
    const priorityMembers = labelMembers(rule.priority_members)
    const priorityZones = Array.isArray(rule.priority_zone)
      ? rule.priority_zone.map(String).filter(Boolean).join(', ')
      : ''
    const slaTargets = asRows(rule.sla)
    return {
      id: rule.id != null ? Number(rule.id) : '—',
      name: strOrDash(rule.name),
      source: strOrDash(rule.src),
      destination: strOrDash(rule.dst),
      criteria: formatCriteria(rule),
      members: [priorityMembers, priorityZones ? `Zones: ${priorityZones}` : ''].filter(Boolean).join(' | ') || '—',
      sla: slaTargets.length
        ? slaTargets.map((item) => `${strOrDash(item.health_check)} #${strOrDash(item.id)}: ${strOrDash(item.resolution_status)}`).join('; ')
        : strOrDash(rule.health_check),
      port: formatPortRange(rule.start_port, rule.end_port),
      protocol: formatProtocol(rule.protocol),
      status: titleStatus(rule.status, 'Enable'),
      detailRow: { ...rule, vdom: entry.vdom },
    }
  })
}

export function buildSlaRows(entry: Record<string, unknown>): SdwanTableRow[] {
  const rules = asRows(entry.services)
  const labelMembers = memberLabeler(entry)
  return asRows(entry.health_checks).map((hc) => {
    const slaList = asRows(hc.sla)
    const firstSla = slaList[0] ?? {}
    const sysDns = String(hc.system_dns ?? '').trim().toLowerCase() === 'enable'
    const server = sysDns ? 'System DNS' : strOrDash(hc.server)
    const protocol = hc.protocol ? String(hc.protocol).toUpperCase() : 'PING'
    // FortiOS Performance SLA uses member selector 0 for all participants.
    // Preserve the existing omitted-list display; never expand to live links.
    const members = !Array.isArray(hc.members) || !hc.members.length
      || (hc.members.length === 1 && String(hc.members[0]) === '0')
      ? 'All'
      : labelMembers(hc.members)
    const latency = hc.latency_threshold ?? firstSla.latency_threshold
    const jitter = hc.jitter_threshold ?? firstSla.jitter_threshold
    const packetloss = hc.packetloss_threshold ?? firstSla.packetloss_threshold
    const targetIds = slaList.map((item) => item.id).filter((id) => id != null).map(String)
    const selectedBy = rules.flatMap((rule) => asRows(rule.sla)
      .filter((item) => String(item.health_check ?? '') === String(hc.name ?? ''))
      .map((item) => `${strOrDash(rule.id)} → #${strOrDash(item.id)} ${strOrDash(item.resolution_status)}`))
    return {
      name: strOrDash(hc.name),
      server,
      protocol,
      interval: hc.interval != null ? Number(hc.interval) : '—',
      probe_timeout: hc.probe_timeout != null ? Number(hc.probe_timeout) : '—',
      recoverytime: hc.recoverytime != null ? Number(hc.recoverytime) : '—',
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
