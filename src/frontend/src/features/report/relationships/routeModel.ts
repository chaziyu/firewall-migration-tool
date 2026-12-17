import type { ReportRow } from '../reportFormatting'
import type { RelationshipGroup, RelationshipModel } from './model'
import type { ReferenceEdge } from './policyModel'

function text(value: unknown): string {
  if (Array.isArray(value)) return value.map(text).filter(Boolean).join(', ')
  return ['string', 'number', 'boolean'].includes(typeof value) ? String(value) : ''
}
const join = (...v: unknown[]) => v.map(text).filter(Boolean).join(' · ')
export type RoutePathStep = { label: string; value: string }
export function routePath(vendor: string, row: ReportRow): RoutePathStep[] {
  const destination = text(row.destination) || text(row.destination_address) || 'Not reported'
  const kind = text(row.nexthop_type)
  const blackhole = text(row.blackhole).toLowerCase() === 'enable' || kind === 'discard' || kind === 'blackhole'
  const context = vendor === 'fortigate'
    ? join(row.vdom, row.vrf == null ? '' : 'VRF ' + text(row.vrf))
    : join(row.scope, row.router, row.vrf)
  const steps: RoutePathStep[] = [{ label: 'Routing context', value: context || 'Not reported' }, { label: 'Destination', value: destination }]
  if (blackhole) return [...steps, { label: 'Configured action', value: 'Discard / blackhole' }]
  if (vendor === 'palo_alto' && ['next-vr', 'next-lr', 'next-vrf'].includes(kind)) {
    return [...steps, { label: 'Configured next routing context', value: join(kind, row.nexthop ?? row.gateway) || 'Not reported' }]
  }
  const dynamic = text(row.dynamic_gateway).toLowerCase() === 'enable'
  steps.push({ label: 'Configured next hop', value: dynamic ? 'Dynamic gateway' : join(row.gateway ?? row.nexthop_ip_address ?? row.nexthop, kind) || 'Not reported' })
  steps.push({ label: 'Configured egress', value: join(row.device, row.sdwan_zone) || 'Not reported' })
  return steps
}
export function routeRelationshipModel(vendor: string, row: ReportRow, edges: ReferenceEdge[]): RelationshipModel {
  const groups = new Map<string, RelationshipGroup>()
  const groupFor = (label: string, relation: RelationshipGroup['relation']) => {
    let group = groups.get(label)
    if (!group) { group = { label, relation, nodes: [] }; groups.set(label, group) }
    return group
  }
  for (const edge of edges) {
    const relation = edge.category === 'Gateway subnet evidence' || edge.category === 'VPN associations' ? 'associated' : 'direct'
    groupFor(edge.category, relation).nodes.push({
      label: edge.name, detail: join(edge.field.replaceAll('_', ' '), edge.scope, edge.reason), status: edge.status,
      evidence: { sourceId: edge.source_id, targetId: edge.target_id ?? undefined, field: edge.field, direction: edge.direction ?? 'outgoing' },
      target: edge.status === 'resolved' && edge.target ? edge.target : undefined,
    })
  }
  for (const detail of (Array.isArray(row.review) ? row.review : typeof row.review === 'string' ? [row.review] : [])) {
    if (typeof detail === 'string' && detail.trim()) groupFor('Existing route findings', 'associated').nodes.push({ label: 'Review finding', detail, status: 'review' })
  }
  if (!groups.size) groups.set('Route references', { label: 'Route references', relation: 'direct', nodes: [], empty: 'No additional reference evidence reported.' })
  const preference = vendor === 'fortigate' ? join(row.distance == null ? '' : 'Distance ' + text(row.distance), row.priority == null ? '' : 'Priority ' + text(row.priority))
    : join(row.distance == null ? '' : 'AD ' + text(row.distance), row.metric == null ? '' : 'Metric ' + text(row.metric))
  return { root: { label: text(row.route_id ?? row.name) || 'Static route', detail: join(row.destination, row.destination_address, preference, row.status) },
    layout: 'network', groups: [...groups.values()],
    note: 'Configured route evidence only. Subnet containment is not gateway reachability. Recursive next-hop resolution, route installation, ECMP, dynamic routing and live forwarding are not verified.' }
}
