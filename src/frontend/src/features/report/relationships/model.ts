import type { VpnInspectorRow } from '../../source/types'
import type { Address, Reference } from '../objects/analysis/types'
import { fieldLabel } from '../presentation/columns.ts'

export type RelationshipNode = {
  label: string
  detail: string
  evidence?: { sourceId: string; targetId?: string; field: string; direction: 'outgoing' | 'incoming' }
  status?: string
  target?: { id: string; section: string }
}
export type RelationshipGroup = { label: string; relation: 'associated' | 'direct' | 'indirect'; nodes: RelationshipNode[]; empty?: string; total?: number }
export type RelationshipModel = { root: RelationshipNode; groups: RelationshipGroup[]; note: string; layout?: 'vpn' | 'dependency' | 'policy' | 'nat' | 'network' }

type Row = Record<string, unknown>
const record = (value: unknown): Row => value && typeof value === 'object' && !Array.isArray(value) ? value as Row : {}
const rows = (value: unknown): Row[] => Array.isArray(value) ? value.filter((item): item is Row => !!item && typeof item === 'object' && !Array.isArray(item)) : []
function text(value: unknown): string {
  if (Array.isArray(value)) return value.map(text).filter(Boolean).join(', ')
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean' ? String(value) : ''
}
const join = (...values: unknown[]) => values.map(text).filter(Boolean).join(' · ')
const node = (label: string, detail: string): RelationshipNode => ({ label, detail })
function fields(row: Row, definitions: [string, string][]): RelationshipNode[] {
  return definitions.flatMap(([label, key]) => {
    const value = text(row[key])
    return value ? [node(label, value)] : []
  })
}
export function vpnRelationships(tunnel: VpnInspectorRow, isPanos: boolean): RelationshipModel {
  const phase1 = record(tunnel.phase1)
  const binding = record(tunnel.binding)
  const ike = isPanos
    ? rows(phase1.ike_gateways).map(gw => node(text(gw.name) || 'IKE gateway', join(gw.ike_version, gw.peer_address, gw.local_interface, gw.ike_crypto_profile)))
    : fields(phase1, [['IKE version', 'ike_version'], ['Remote gateway', 'remote_gateway'], ['Local interface', 'interface'], ['Proposal', 'proposal'], ['DH groups', 'dh_groups']])
  if (isPanos) ike.push(...fields(phase1, [['IPsec crypto profile', 'ipsec_crypto_profile'], ['ESP encryption', 'ipsec_esp_encryption'], ['ESP authentication', 'ipsec_esp_authentication'], ['IPsec DH group', 'ipsec_dh_group']]))
  const selectors = rows(tunnel.phase2).map(p => node(text(p.name) || 'Selector', join('Local: ' + (text(p.local_selector) || 'not reported'), 'Remote: ' + (text(p.remote_selector) || 'not reported'), p.proposal, p.protocol)))
  const interfaces = fields(binding, [['Tunnel interface', 'tunnel_interface'], ['Tunnel IP', 'tunnel_ip'], ['Underlying interface', 'underlying_interface'], ['Zones', 'zones'], ['Virtual router / VRF', 'virtual_router']])
  if (!text(binding.tunnel_interface) && text(tunnel.tunnel_interface)) interfaces.unshift(node('Tunnel interface', text(tunnel.tunnel_interface)))
  return {
    layout: 'vpn',
    root: node(tunnel.name, join(tunnel.vdom ?? tunnel.scope, tunnel.vpn_mode, tunnel.remote_gateway)),
    groups: [
      { label: 'IKE / Phase 1', relation: 'associated', nodes: ike },
      { label: isPanos ? 'IPsec / Proxy IDs' : 'IPsec / Phase 2', relation: 'associated', nodes: selectors },
      { label: 'Interface & zones', relation: 'associated', nodes: interfaces },
      { label: 'Static routes', relation: 'associated', nodes: rows(tunnel.routes).map(r => node(text(r.destination) || text(r.route_id) || 'Route', join(r.route_id, r.device, r.gateway))) },
      { label: 'Firewall policies', relation: 'associated', nodes: rows(tunnel.policies).map(p => node(text(p.name ?? p.policy_id) || 'Policy', join(text(p.from_zones ?? p.srcintf) ? 'From: ' + text(p.from_zones ?? p.srcintf) : '', text(p.to_zones ?? p.dstintf) ? 'To: ' + text(p.to_zones ?? p.dstintf) : '', text(p.source ?? p.srcaddr) ? 'Source: ' + text(p.source ?? p.srcaddr) : '', text(p.destination ?? p.dstaddr) ? 'Destination: ' + text(p.destination ?? p.dstaddr) : '', p.action, p.nat == null ? '' : 'NAT: ' + text(p.nat)))) },
    ],
    note: 'Configuration associations from the VPN inspector, not packet-processing order or observed tunnel status. Missing evidence does not establish a fault.',
  }
}
const referenceSections: Record<string, string> = {
  policies: 'Firewall policy', vips: 'VIP', vip_groups: 'VIP group', interfaces: 'Interface',
  interface_topology: 'Interface', addresses: 'Address', address_groups: 'Address group',
  services: 'Service', service_groups: 'Service group', routes: 'Static route', nat: 'NAT rule',
  applications: 'Application', custom_applications: 'Application', application_groups: 'Application group', application_filters: 'Application filter',
  central_snat: 'Central SNAT rule', ip_pools: 'IP pool', zones: 'Zone',
}
const sharedReferenceFields = new Set(['srcaddr', 'dstaddr', 'srcintf', 'dstintf', 'extintf'])
export function referenceSectionLabel(section?: string | null) {
  return section ? referenceSections[section] ?? section.replaceAll('_', ' ') : ''
}
export function referenceFieldLabel(field: string) {
  const label = field === 'members' || field === 'member' ? 'Member' : sharedReferenceFields.has(field) ? fieldLabel(field) : ''
  return label ? label + ' (' + field + ')' : field
}

export function objectRelationships(row: Address, references: Reference[], field: 'direct' | 'indirect'): RelationshipModel {
  return {
    layout: 'dependency',
    root: node(row.name, join(row.normalized_value || row.address_kind, row.scope_id)),
    groups: [{
      label: field === 'direct' ? 'Used by' : 'Used indirectly by',
      relation: field,
      nodes: references.map(edge => ({
        label: edge.source_name || edge.source_object_id || 'Reference owner not reported',
        detail: join(referenceSectionLabel(edge.source_section), edge.scope_id !== row.scope_id ? edge.scope_id : '', referenceFieldLabel(edge.reference_field ?? ''), edge.configured_name && (field === 'indirect' || edge.configured_name !== row.name) ? 'References: ' + edge.configured_name : '', edge.resolution_reason),
        status: edge.resolution_status || 'unverified',
        target: edge.source_object_id && edge.source_section && edge.resolution_status === 'resolved' ? { id: edge.source_object_id, section: edge.source_section } : undefined,
      })),
    }],
    note: field === 'indirect'
      ? 'Indirect dependencies are reported by the reference index. Intermediate paths are not provided by this response; no direct edge is inferred. Reference coverage may be incomplete.'
      : 'Direct reference occurrences from the reference index. Multiple occurrences may belong to the same record. No references found does not establish safe deletion.',
  }
}

export function groupRelationships(row: Row): RelationshipModel {
  const members = rows(row.relationship_members)
  const member = (edge: Row): RelationshipNode => ({
    label: text(edge.configured_name) || 'Member name not reported',
    detail: join(edge.target_section, edge.reference_type, edge.resolution_reason),
    status: text(edge.resolution_status) || 'unverified',
    target: edge.resolution_status === 'resolved' && text(edge.target_object_id) && text(edge.target_section)
      ? { id: text(edge.target_object_id), section: text(edge.target_section) } : undefined,
  })
  const groups: RelationshipGroup[] = [
    { label: 'Configured members', relation: 'direct', nodes: members.filter(edge => edge.reference_type !== 'group_exclusion').map(member) },
  ]
  const excluded = members.filter(edge => edge.reference_type === 'group_exclusion')
  if (excluded.length) groups.push({
    label: row.exclusion_enabled === true ? 'Configured exclusions' : 'Configured exclusions (not enabled)',
    relation: 'direct',
    nodes: excluded.map(member),
  })
  return {
    layout: 'dependency',
    root: node(text(row.name ?? row.object_name) || 'Address group', join(row.scope ?? row.vdom, row.membership_completeness)),
    groups,
    note: row.membership_completeness === 'runtime_dependent'
      ? 'Effective membership depends on runtime tags; only reported configuration references are shown.'
      : 'Direct configured membership only. Open a resolved nested group to inspect its own members. Exclusions are shown separately.',
  }
}

export function combinedObjectRelationships(row: Address): RelationshipModel {
  const direct = objectRelationships(row, row.direct ?? [], 'direct')
  const indirect = objectRelationships(row, row.indirect ?? [], 'indirect')
  return {
    ...direct,
    groups: [
      { ...direct.groups[0], total: row.direct_reference_occurrences, empty: 'No direct reference occurrences on this page.' },
      { ...indirect.groups[0], total: row.indirect_reference_occurrences, empty: 'No indirect reference occurrences on this page.' },
    ],
    note: 'Reference occurrences may share an owner. Intermediate dependency paths are not reported. No references found does not establish safe deletion.',
  }
}

/** Presentation only: normalize display labels without changing vendor status codes. */
export function relationshipStatusLabel(value: string) {
  const normalized = value.trim().toLowerCase().replace(/[ -]+/g, '_')
  const labels: Record<string, string> = {
    resolved: 'Resolved', unresolved: 'Unresolved', missing: 'Missing', missing_from_source: 'Missing from source',
    ambiguous: 'Ambiguous', source_only: 'Source only',
    predefined: 'Predefined', vendor_predefined: 'Predefined', vendor_predefined_reference: 'Predefined',
    runtime_dependent: 'Runtime dependent',
    literal: 'Literal', derived: 'Derived evidence', reported: 'Reported association', configured: 'Configured',
    unverified: 'Unverified', review: 'Review', enabled: 'Enabled', disabled: 'Disabled',
  }
  return labels[normalized] ?? value.replaceAll('_', ' ')
}

export function relationshipStatusTone(value: string) {
  const normalized = value.trim().toLowerCase().replace(/[ -]+/g, '_')
  if (['unresolved', 'missing', 'missing_from_source', 'ambiguous', 'review', 'runtime_dependent'].includes(normalized)) return 'review'
  if (['unverified', 'source_only', 'predefined', 'vendor_predefined', 'vendor_predefined_reference'].includes(normalized)) return 'muted'
  return 'neutral'
}

const ROLE_LABELS: Record<string, [string, string]> = {
  srcintf: ['Source interface', 'Source interfaces'],
  dstintf: ['Destination interface', 'Destination interfaces'],
  srcaddr: ['Source address', 'Source addresses'],
  srcaddr6: ['Source IPv6 address', 'Source IPv6 addresses'],
  dstaddr: ['Destination address', 'Destination addresses'],
  dstaddr6: ['Destination IPv6 address', 'Destination IPv6 addresses'],
  source: ['Source address', 'Source addresses'],
  destination: ['Destination address', 'Destination addresses'],
  service: ['Service', 'Services'],
  services: ['Service', 'Services'],
  schedule: ['Schedule', 'Schedules'],
  webfilter_profile: ['Web filtering', 'Web filtering'],
  application_list: ['Application control', 'Application control'],
  app_list: ['Application control', 'Application control'],
  ssl_ssh_profile: ['SSL/SSH inspection', 'SSL/SSH inspection'],
  av_profile: ['Antivirus', 'Antivirus'],
  ips_sensor: ['IPS sensor', 'IPS sensors'],
  dnsfilter_profile: ['DNS filtering', 'DNS filtering'],
  waf_profile: ['WAF profile', 'WAF profiles'],
  file_filter_profile: ['File filtering', 'File filtering'],
  emailfilter_profile: ['Email filtering', 'Email filtering'],
  dlp_sensor: ['DLP', 'DLP'],
  dlp_profile: ['DLP', 'DLP'],
  voip_profile: ['VoIP profile', 'VoIP profiles'],
  icap_profile: ['ICAP profile', 'ICAP profiles'],
  poolname: ['IP pool', 'IP pools'],
  poolname6: ['IPv6 pool', 'IPv6 pools'],
  extintf: ['External interface', 'External interfaces'],
  members: ['Member', 'Members'],
  member: ['Member', 'Members'],
  from: ['Source zone', 'Source zones'],
  from_zones: ['Source zone', 'Source zones'],
  to: ['Destination zone', 'Destination zones'],
  to_zones: ['Destination zone', 'Destination zones'],
  application: ['Application', 'Applications'],
}

/** Presentation-only semantic role label; callers keep the raw key for tooltips and search. */
export function semanticRoleLabel(field: string, count = 1): string {
  const key = field.trim().toLowerCase()
  const pair = ROLE_LABELS[key]
  if (pair) return count > 1 ? pair[1] : pair[0]
  return fieldLabel(key)
}

export function classifyRelationshipGroup(label: string): { direction: 'outgoing' | 'incoming' | 'findings' | 'none'; title: string } {
  const trimmed = label.trim()
  if (/^(existing findings|existing route findings|configuration findings)$/i.test(trimmed)) {
    return { direction: 'findings', title: 'Configuration findings' }
  }
  if (trimmed.startsWith('References to · ')) {
    return { direction: 'outgoing', title: trimmed.slice('References to · '.length) }
  }
  if (trimmed.startsWith('Used by · ')) {
    return { direction: 'incoming', title: trimmed.slice('Used by · '.length) }
  }
  if (trimmed === 'Used by' || trimmed === 'Used indirectly by') {
    return { direction: 'incoming', title: trimmed }
  }
  return { direction: 'none', title: trimmed }
}

export function relationshipPageTotal(group: RelationshipGroup | undefined, fallback: number) {
  return Math.max(0, group?.total ?? fallback)
}


export function checkpointVpnRelationships(row: Row): RelationshipModel {
  const group = (label: string, key: string): RelationshipGroup => ({
    label, relation: 'associated',
    nodes: Array.isArray(row[key]) ? (row[key] as unknown[]).map(value => node(text(value), label)).filter(item => item.label) : [],
  })
  return {
    layout: 'vpn',
    root: node(text(row.name) || 'VPN configuration', join(row.scope, row.community_type)),
    groups: [
      group('Center gateways', 'centers'), group('Satellite gateways', 'satellites'),
      group('Participating gateways', 'gateways'), group('Clusters', 'clusters'),
      group('Interoperable devices', 'interoperable_devices'), group('VPN domains', 'vpn_domains'),
      group('Virtual tunnel interfaces', 'vtis'),
      { label: 'Referencing rules', relation: 'direct', nodes: rows(row.incoming_references).map(edge =>
        node(text(edge.source_name) || 'Rule', join(edge.scope_id, edge.reference_field, edge.configured_name))) },
    ],
    note: 'Configured community associations and resolved direct references only. Operational tunnel state and uncollected relationships are not inferred.',
  }
}
