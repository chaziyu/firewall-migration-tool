import type { ReportRow } from '../reportFormatting'
import type { RelationshipGroup, RelationshipModel, RelationshipNode } from './model'
import type { ReferenceEdge } from './policyModel'

export const records = (v: unknown): ReportRow[] => Array.isArray(v) ? v.filter((r): r is ReportRow => !!r && typeof r === 'object' && !Array.isArray(r)) : []
export function networkText(v: unknown): string {
  return Array.isArray(v) ? v.map(networkText).filter(Boolean).join(', ') : ['string', 'number', 'boolean'].includes(typeof v) ? String(v) : ''
}
const join = (...v: unknown[]) => v.map(networkText).filter(Boolean).join(' · ')
const values = (v: unknown): string[] => (Array.isArray(v) ? v : [v]).map(networkText).filter(Boolean)
const scope = (r: ReportRow) => networkText(r.vdom ?? r.scope)
const human = (v: unknown) => networkText(v).replaceAll('_', ' ').replaceAll('-', ' ')
const status = (v: unknown) => networkText(v).toLowerCase().replaceAll(' ', '_')
export type TopologyNode = { id: string; row: ReportRow; label: string; parentId?: string; detail: string }
export function topologyNodes(rows: ReportRow[]): TopologyNode[] {
  const counts = new Map<string, number>()
  for (const row of rows) {
    const id = networkText(row.topology_id)
    if (id) counts.set(id, (counts.get(id) ?? 0) + 1)
  }
  const unique = new Set([...counts].filter(([, count]) => count === 1).map(([id]) => id))
  return rows.map((row, i) => {
    const sourceId = networkText(row.topology_id)
    const parent = networkText(row.topology_parent_id)
    const id = unique.has(sourceId) ? sourceId : 'display:' + i
    return { id, row, label: networkText(row.name) || 'Unnamed interface',
      parentId: unique.has(sourceId) && unique.has(parent) && parent !== sourceId ? parent : undefined,
      detail: join(human(row.kind ?? row.object_family), scope(row), row.ip, row.ipv6_address) }
  })
}
export function topologyModel(nodes: TopologyNode[], selected: TopologyNode): RelationshipModel {
  const lookup = new Map(nodes.map(n => [n.id, n]))
  const node = (n: TopologyNode, detail = n.detail): RelationshipNode => ({
    label: n.label, detail, target: { id: n.id, section: 'topology-local' },
  })
  const parent = selected.parentId ? lookup.get(selected.parentId) : undefined
  const children = nodes.filter(n => n.parentId === selected.id)
  const groups: RelationshipGroup[] = [
    { label: 'Parent / attachment', relation: 'associated', nodes: parent ? [node(parent, join(parent.detail, human(selected.row.topology_relation_type ?? selected.row.relationship_type)))] : [], empty: 'No resolved parent in this view.' },
    { label: 'Child / member interfaces', relation: 'associated', nodes: children.map(n => node(n, join(n.detail, human(n.row.topology_relation_type ?? n.row.relationship_type)))) },
  ]
  const edges = records(selected.row.topology_relationships)
  const seen = new Set<string>()
  const evidence: RelationshipNode[] = []
  for (const edge of edges) {
    const sourceId = networkText(edge.source_id), targetId = networkText(edge.target_id)
    const outgoing = sourceId === selected.id
    if (!outgoing && targetId !== selected.id) continue
    const key = JSON.stringify([sourceId, targetId, edge.relation_type, edge.field, edge.target_name, edge.status])
    if (seen.has(key)) continue
    seen.add(key)
    const other = lookup.get(outgoing ? targetId : sourceId)
    const resolved = status(edge.status) === 'resolved'
    evidence.push({
      label: other?.label ?? (networkText(outgoing ? edge.target_name : edge.source_name) || 'Unreported target'),
      detail: join(human(edge.relation_type), edge.field, outgoing ? edge.target_scope : edge.source_scope, edge.reason),
      status: status(edge.status) || 'unverified',
      evidence: { sourceId, targetId: targetId || undefined, field: networkText(edge.field ?? edge.relation_type), direction: outgoing ? 'outgoing' : 'incoming' },
      target: resolved && other ? { id: other.id, section: 'topology-local' } : undefined,
    })
  }
  if (evidence.length) groups.push({ label: 'Configured relationship evidence', relation: 'direct', nodes: evidence })
  if (!parent) {
    const names = [...new Set(values(selected.row.parent ?? selected.row.hierarchy_parent))].filter(name => name !== selected.label)
    if (names.length) groups[0].nodes.push(...names.map(label => ({ label, detail: 'Reported parent name', status: 'reported' })))
  }
  const childNames = new Set(children.map(n => n.label))
  for (const label of [...new Set([...values(selected.row.members), ...values(selected.row.aggregate_members)])]) {
    if (label !== selected.label && !childNames.has(label)) groups[1].nodes.push({ label, detail: 'Configured member name', status: 'reported' })
  }
  const associations: RelationshipNode[] = []
  for (const [label, field] of [['Security zone', 'security_zone'], ['Zone', 'zone'], ['SD-WAN zone', 'sdwan_zone'], ['Virtual router', 'virtual_routers'], ['Imported VSYS', 'imported_vsys'], ['Security zone', 'zone_memberships'], ['Routing instance', 'routing_instance_memberships'], ['Aggregate parent', 'aggregate_parent'], ['Aggregate member', 'aggregate_members'], ['Redundant parent', 'redundant_parent'], ['Redundant member', 'redundant_members']]) {
    for (const name of values(selected.row[field])) associations.push({ label: name, detail: label, status: 'reported' })
  }
  if (associations.length) groups.push({ label: 'Reported network associations', relation: 'associated', nodes: associations })
  const issues = [...new Set([...values(selected.row.topology_issues), ...values(selected.row.issues)])]
  if (issues.length) groups.push({ label: 'Existing topology findings', relation: 'associated', nodes: issues.map(detail => ({ label: 'Review finding', detail, status: 'review' })) })
  return { root: node(selected), groups, layout: 'network',
    note: 'Logical topology from the configuration. Parent links use reported hierarchy IDs; physical cabling, link state and forwarding are not verified.' }
}

type SdwanKind = 'zone' | 'member' | 'rule' | 'sla'
export type SdwanNode = { id: string; kind: SdwanKind; row: ReportRow; label: string; detail: string }
export const sdwanKindLabel: Record<SdwanKind, string> = { zone: 'Zone', member: 'Member', rule: 'Service rule', sla: 'Health check' }
export function sdwanNodes(entry: ReportRow): SdwanNode[] {
  const result: SdwanNode[] = []
  for (const [kind, field] of [['zone', 'zones'], ['member', 'members'], ['rule', 'services'], ['sla', 'health_checks']] as const) {
    records(entry[field]).forEach((row, i) => {
      const label = kind === 'member' ? (networkText(row.interface) || 'Member') + (row.seq_num == null ? '' : ' #' + networkText(row.seq_num))
        : networkText(row.name ?? row.id) || sdwanKindLabel[kind]
      const detail = kind === 'member' ? join(row.effective_zone ?? row.zone, row.zone_resolution === 'Default' ? 'Default zone' : '', row.gateway, row.status ? 'Configured: ' + networkText(row.status) : '')
        : kind === 'rule' ? join(row.mode, row.link_cost_factor, row.status ? 'Configured: ' + networkText(row.status) : '', row.src ? 'Source: ' + networkText(row.src) : '', row.dst ? 'Destination: ' + networkText(row.dst) : '')
        : kind === 'sla' ? join(row.server, row.protocol) : join(row.minimum_sla_meet_members == null ? '' : 'Minimum SLA members: ' + networkText(row.minimum_sla_meet_members))
      result.push({ id: kind + ':' + i, kind, row, label, detail })
    })
  }
  return result
}
export function sdwanModel(entry: ReportRow, nodes: SdwanNode[], selected: SdwanNode, consumers: (ReferenceEdge & { zone?: string; member?: number })[] = []): RelationshipModel {
  const groups = new Map<string, RelationshipGroup>()
  function add(label: string, item: RelationshipNode, relation: RelationshipGroup['relation'] = 'direct') {
    const group: RelationshipGroup = groups.get(label) ?? { label, relation, nodes: [] }
    group.nodes.push(item); groups.set(label, group)
  }
  const node = (n: SdwanNode, field: string): RelationshipNode => ({ label: n.label, detail: join(field, n.detail), status: 'resolved', target: { id: n.id, section: 'sdwan-local' } })
  const key = (n: SdwanNode) => networkText(n.kind === 'member' ? n.row.seq_num : n.kind === 'rule' ? n.row.id : n.row.name)
  function reference(kind: SdwanKind, name: string, field: string): RelationshipNode {
    const matches = nodes.filter(n => n.kind === kind && key(n) === name)
    return matches.length === 1 ? node(matches[0], field) : { label: name, detail: field, status: matches.length ? 'ambiguous' : 'unresolved' }
  }
  const ownKey = key(selected)
  const unique = !!ownKey && nodes.filter(n => n.kind === selected.kind && key(n) === ownKey).length === 1
  const fields = (n: SdwanNode): [SdwanKind, string, string][] => {
    const r = n.row
    if (n.kind === 'member') return values(r.effective_zone ?? r.zone).map(v => ['zone', v, r.zone_resolution === 'Default' ? 'Default zone' : 'Configured zone'] as [SdwanKind, string, string])
    if (n.kind === 'rule') return [
      ...values(r.priority_members).map(v => ['member', v, 'Priority member'] as [SdwanKind, string, string]),
      ...values(r.priority_zone).map(v => ['zone', v, 'Priority zone'] as [SdwanKind, string, string]),
      ...values(r.health_check).map(v => ['sla', v, 'Health check'] as [SdwanKind, string, string]),
    ]
    if (n.kind === 'sla') return values(r.members).map(v => ['member', v, 'Monitored member'] as [SdwanKind, string, string])
    return []
  }
  for (const [kind, name, field] of fields(selected)) add(sdwanKindLabel[kind] + ' references', reference(kind, name, field))
  if (selected.kind === 'rule') {
    for (const target of records(selected.row.sla)) {
      const name = networkText(target.health_check)
      const item = reference('sla', name, 'SLA target #' + (networkText(target.id) || 'not reported'))
      const resolution = status(target.resolution_status)
      if (resolution !== 'resolved') { item.status = resolution || 'unverified'; item.target = undefined }
      add('SLA targets', item)
    }
  }
  if (unique) for (const other of nodes) {
    if (other.id === selected.id) continue
    for (const [kind, name, field] of fields(other)) if (kind === selected.kind && name === ownKey) add(sdwanKindLabel[other.kind] + ' consumers', node(other, field))
    if (selected.kind === 'sla' && other.kind === 'rule') {
      for (const target of records(other.row.sla)) if (networkText(target.health_check) === ownKey) {
        const item = node(other, 'SLA target #' + (networkText(target.id) || 'not reported'))
        const resolution = status(target.resolution_status)
        if (resolution !== 'resolved') { item.status = resolution || 'unverified'; item.target = undefined }
        add('Service rule SLA consumers', item)
      }
    }
  }
  if (unique && (selected.kind === 'zone' || selected.kind === 'member')) for (const edge of consumers.filter(e => selected.kind === 'zone' ? e.zone === ownKey : String(e.member ?? '') === ownKey)) {
    add(edge.category, { label: edge.name, detail: join(edge.field, edge.scope, edge.reason), status: edge.status,
      evidence: { sourceId: edge.source_id, targetId: edge.target_id ?? undefined, field: edge.field, direction: 'incoming' },
      target: edge.status === 'resolved' && edge.target ? edge.target : undefined })
  }
  if (selected.kind === 'sla') for (const target of records(selected.row.sla)) {
    add('Configured SLA thresholds', { label: 'Target #' + (networkText(target.id) || 'not reported'), detail: join(target.latency_threshold == null ? '' : 'Latency: ' + networkText(target.latency_threshold) + ' ms', target.jitter_threshold == null ? '' : 'Jitter: ' + networkText(target.jitter_threshold) + ' ms', target.packetloss_threshold == null ? '' : 'Loss: ' + networkText(target.packetloss_threshold) + '%'), status: 'configured' }, 'associated')
  }
  if (!groups.size) groups.set('Relationships', { label: 'Relationships', relation: 'direct', nodes: [], empty: 'No explicit reference evidence reported for this item.' })
  const review = values(selected.row.review)
  for (const detail of review) add('Existing findings', { label: 'Review finding', detail, status: 'review' }, 'associated')
  return { root: { label: selected.label, detail: join(sdwanKindLabel[selected.kind], scope(entry), selected.detail) }, groups: [...groups.values()], layout: 'network',
    note: 'Configured and resolved vendor-default zone membership, member, rule and SLA references are drawn. Configured thresholds are not measurements; current member health and selected ISP are unknown.' }
}
