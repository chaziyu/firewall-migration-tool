import { referenceSectionLabel, referenceFieldLabel, type RelationshipGroup, type RelationshipModel, type RelationshipNode } from './model.ts'
import type { ReportRow } from '../reportFormatting'
import { isSystemRelationshipSection, systemNeedsEvidence } from './systemModel.ts'

export type ReferenceEdge = {
  source_id: string; category: string; field: string; name: string; status: string
  target?: { id: string; section: string } | null
  target_id?: string | null; direction?: 'incoming' | 'outgoing'
  reason?: string | null; scope?: string | null
}
export type NatMapping = { label: string; original: string; translated: string; detail: string }
const supported = { fortigate: ['policies', 'nat', 'central_snat', 'vips', 'vip_groups', 'ip_pools', 'routes'], palo_alto: ['policies', 'nat', 'routes'] }
export function supportsPolicyRelationships(vendor: string, section: string) {
  return isSystemRelationshipSection(vendor, section) || ((vendor === 'fortigate' || vendor === 'palo_alto') && supported[vendor].includes(section))
}
export function needsReferenceEvidence(vendor: string, section: string) {
  if (isSystemRelationshipSection(vendor, section)) return systemNeedsEvidence(vendor, section)
  return supportsPolicyRelationships(vendor, section) && !(vendor === 'fortigate' && section === 'nat')
}
const record = (v: unknown): ReportRow => v && typeof v === 'object' && !Array.isArray(v) ? v as ReportRow : {}
const value = (v: unknown): string => Array.isArray(v) ? v.map(value).filter(Boolean).join(', ') : ['string', 'number', 'boolean'].includes(typeof v) ? String(v) : ''
const join = (...values: unknown[]) => values.map(value).filter(Boolean).join(' · ')
function mapping(label: string, original: unknown, translated: unknown, ...detail: unknown[]): NatMapping {
  return { label, original: value(original) || 'Not reported', translated: value(translated) || 'Not reported', detail: join(...detail) }
}
export function natMappings(vendor: string, section: string, row: ReportRow): NatMapping[] {
  if (vendor === 'palo_alto' && section === 'nat') {
    const source = record(row.source_translation), destination = record(row.destination_translation), dynamic = record(row.dynamic_destination_translation)
    return [
      ...(Object.keys(source).length ? [mapping('Source translation', row.source, source.translated_addresses ?? source.translated_address ?? source.ip ?? source.interface, source.translation_type, source.interface ? 'Interface: ' + value(source.interface) : '', source.bi_directional ? 'Bidirectional: ' + value(source.bi_directional) : '')] : []),
      ...(Object.keys(destination).length ? [mapping('Destination translation', row.destination, destination.translated_address, destination.translated_port ? 'Translated port: ' + value(destination.translated_port) : '')] : []),
      ...(Object.keys(dynamic).length ? [mapping('Dynamic destination translation', row.destination, dynamic.translated_addresses, dynamic.translated_port ? 'Translated port: ' + value(dynamic.translated_port) : '', dynamic.distribution)] : []),
    ]
  }
  if (vendor !== 'fortigate') return []
  if (section === 'vips') return [mapping('VIP destination mapping', join(row.extip, row.extaddr), join(row.mappedip, row.mapped_addr, row.ipv4_mappedip), row.type, row.extintf ? 'Interface: ' + value(row.extintf) : '', row.portforward ? 'Port forwarding: ' + value(row.portforward) : '', row.extport ? 'External port: ' + value(row.extport) : '', row.mappedport ? 'Mapped port: ' + value(row.mappedport) : '', row.ipv4_mappedport ? 'IPv4 mapped port: ' + value(row.ipv4_mappedport) : '', row.protocol)]
  if (section === 'ip_pools') return [mapping('Configured pool range', join(row.source_startip, row.source_endip), join(row.startip, row.endip), row.type, row.associated_interface)]
  if (section === 'central_snat') return [mapping('Central SNAT settings', join(row.orig_addr, row.orig_addr6), join(row.nat_ippool, row.nat_ippool6), row.nat ? 'NAT: ' + value(row.nat) : '', row.orig_port ? 'Original port: ' + value(row.orig_port) : '', row.nat_port ? 'NAT port: ' + value(row.nat_port) : '', row.status, row.nat_applicability)]
  if (section === 'nat') return [mapping('Derived source translation', 'See referencing policy', row.snat_address_display ?? join(row.translated_addresses, row.pool_names), row.translation_type, row.egress_interfaces, row.nat_applicability)]
  if (section === 'policies' && (value(row.nat) || value(row.poolname) || value(row.poolname6))) return [mapping('Policy NAT settings', join(row.source_addresses, row.source_addresses_ipv6), join(row.poolname, row.poolname6, row.natip), row.nat ? 'NAT: ' + value(row.nat) : '', row.ippool ? 'IP pool: ' + value(row.ippool) : '')]
  return []
}
export function policyRelationshipModel(vendor: string, section: string, row: ReportRow, edges: ReferenceEdge[]): RelationshipModel {
  const groups = new Map<string, RelationshipGroup>()
  for (const edge of edges) {
    const category = edge.category
    const incoming = edge.direction === 'incoming' || (!edge.direction && category === 'Referencing configuration')
    const groupLabel = incoming ? (category === 'Referencing configuration' ? 'Used by' : 'Used by · ' + category) : 'References to · ' + category
    let group = groups.get(groupLabel)
    if (!group) { group = { label: groupLabel, relation: 'direct', nodes: [] }; groups.set(groupLabel, group) }
    const reason = edge.status === 'resolved' && edge.reason === 'Explicit reference to selected object' ? '' : edge.reason
    group.nodes.push({ label: edge.name, detail: join(referenceSectionLabel(edge.target?.section), referenceFieldLabel(edge.field), edge.scope !== value(row.vdom ?? row.scope) ? edge.scope : '', reason), status: edge.status,
      evidence: { sourceId: edge.source_id, targetId: edge.target_id ?? undefined, field: edge.field, direction: incoming ? 'incoming' : 'outgoing' },
      target: edge.status === 'resolved' && edge.target ? edge.target : undefined })
  }
  const findings = (Array.isArray(row.review) ? row.review : typeof row.review === 'string' ? [row.review] : []).filter((item): item is string => typeof item === 'string' && !!item.trim())
  if (findings.length) groups.set('Existing findings', { label: 'Existing findings', relation: 'associated', nodes: findings.map((detail): RelationshipNode => ({ label: 'Review finding', detail, status: 'review' })) })
  if (!groups.size) groups.set('Configuration references', { label: 'Configuration references', relation: 'direct', nodes: [], empty: 'No reference evidence reported for this record.' })
  return { root: { label: value(row.name ?? row.policy_name ?? row.policy_id) || 'Selected configuration', detail: join(vendor === 'fortigate' ? row.vdom : row.scope, row.action, row.status, row.disabled == null ? '' : 'Disabled: ' + value(row.disabled)) },
    groups: [...groups.values()], layout: section === 'policies' ? 'policy' : 'nat',
    note: 'Configuration evidence only. Unresolved references do not establish a fault; runtime translation and forwarding are not verified.' }
}
