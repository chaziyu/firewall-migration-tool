import { asRows } from '../reportPresentation'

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
  { key: 'status', label: 'Status' },
]

export const RULE_COLUMNS: SdwanColumn[] = [
  { key: 'id', label: 'ID' },
  { key: 'name', label: 'Name' },
  { key: 'source', label: 'Source' },
  { key: 'destination', label: 'Destination' },
  { key: 'criteria', label: 'Criteria' },
  { key: 'members', label: 'Members' },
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
  { key: 'members', label: 'Members' },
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

export function buildZoneMemberRows(entry: Record<string, unknown>): SdwanTableRow[] {
  const zones = asRows(entry.zones)
  const members = asRows(entry.members)
  const rows: SdwanTableRow[] = []
  const matchedMemberIndexes = new Set<number>()

  for (const zone of zones) {
    const zoneName = String(zone.name ?? '').trim() || '—'
    const zoneMembers: Array<{ member: Record<string, unknown>; index: number }> = []
    members.forEach((member, index) => {
      const mZone = String(member.zone ?? '').trim() || (zones.length === 1 ? zoneName : '')
      if (mZone === zoneName) {
        zoneMembers.push({ member, index })
        matchedMemberIndexes.add(index)
      }
    })
    if (zoneMembers.length > 0) {
      for (const { member } of zoneMembers) {
        rows.push({
          zone: zoneName,
          seq: member.seq_num != null ? Number(member.seq_num) : '—',
          interface: strOrDash(member.interface),
          gateway: strOrDash(member.gateway),
          cost: member.cost != null ? Number(member.cost) : '—',
          priority: member.priority != null ? Number(member.priority) : '—',
          status: titleStatus(member.status, 'Enable'),
          detailRow: {
            ...member,
            vdom: entry.vdom,
            display_name: `${zoneName} · ${strOrDash(member.interface)}`,
            resolved_zone: zoneName,
          },
        })
      }
    } else {
      rows.push({
        zone: zoneName,
        seq: '—',
        interface: '(no members)',
        gateway: '—',
        cost: '—',
        priority: '—',
        status: '—',
        detailRow: { ...zone, vdom: entry.vdom },
      })
    }
  }

  members.forEach((member, index) => {
    if (matchedMemberIndexes.has(index)) return
    rows.push({
      zone: String(member.zone ?? '').trim() || 'virtual-wan-link',
      seq: member.seq_num != null ? Number(member.seq_num) : '—',
      interface: strOrDash(member.interface),
      gateway: strOrDash(member.gateway),
      cost: member.cost != null ? Number(member.cost) : '—',
      priority: member.priority != null ? Number(member.priority) : '—',
      status: titleStatus(member.status, 'Enable'),
      detailRow: {
        ...member,
        vdom: entry.vdom,
        display_name: strOrDash(member.interface),
        resolved_zone: String(member.zone ?? '').trim() || 'virtual-wan-link',
      },
    })
  })

  return rows
}

export function buildRuleRows(entry: Record<string, unknown>): SdwanTableRow[] {
  return asRows(entry.services).map((rule) => {
    const priorityMembers = Array.isArray(rule.priority_members)
      ? rule.priority_members.map(String).filter(Boolean).join(' ')
      : ''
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
      members: priorityMembers || priorityZones || '—',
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
  return asRows(entry.health_checks).map((hc) => {
    const slaList = asRows(hc.sla)
    const firstSla = slaList[0] ?? {}
    const sysDns = String(hc.system_dns ?? '').trim().toLowerCase() === 'enable'
    const server = sysDns ? 'System DNS' : strOrDash(hc.server)
    const protocol = hc.protocol ? String(hc.protocol).toUpperCase() : 'PING'
    const members = Array.isArray(hc.members) && hc.members.length
      ? hc.members.map(String).join(' ')
      : 'All'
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
