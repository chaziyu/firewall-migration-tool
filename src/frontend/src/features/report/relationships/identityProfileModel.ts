import type { IdentityReference } from '../../source/sourceApi'
import type { ReportRow } from '../reportFormatting'
import type { RelationshipGroup, RelationshipModel, RelationshipNode } from './model'

const text = (v: unknown): string => typeof v === 'string' || typeof v === 'number' ? String(v) : ''
const join = (...v: unknown[]) => v.map(text).filter(Boolean).join(' · ')
const human = (v: unknown) => text(v).replaceAll('_', ' ').replaceAll('-', ' ')
const status = (v: unknown) => text(v).trim().toLowerCase().replace(/[ -]+/g, '_') || 'unverified'
function resolution(v: unknown) {
  const value = status(v)
  return value === 'missing' || value === 'missing_from_source' ? 'unresolved' : value
}
const records = (v: unknown): ReportRow[] => Array.isArray(v) ? v.filter((item): item is ReportRow => !!item && typeof item === 'object' && !Array.isArray(item)) : []
function target(id: unknown, section: unknown) {
  return typeof id === 'string' && id && typeof section === 'string' && section ? { id, section } : undefined
}
export function identityRelationshipModel(root: { id: string; name: string; scope?: string; section: string }, data: { dependencies: IdentityReference[]; consumers: IdentityReference[] }): RelationshipModel {
  function node(edge: IdentityReference, incoming: boolean): RelationshipNode {
    const state = resolution(edge.resolution_status)
    const link = state === 'resolved' ? target(edge.object_id, edge.section) : undefined
    return {
      label: edge.configured_name || 'Name not reported',
      detail: join(human(edge.section), edge.scope, human(edge.reference_field), edge.resolution_status || 'Resolution not reported'),
      status: state,
      evidence: { sourceId: incoming ? link?.id ?? '' : root.id, targetId: incoming ? root.id : link?.id,
        field: edge.reference_field, direction: incoming ? 'incoming' : 'outgoing' },
      target: link,
    }
  }
  return {
    root: { label: root.name || 'Selected identity configuration', detail: join(human(root.section), root.scope) },
    layout: 'dependency',
    groups: [
      { label: 'Configured dependencies', relation: 'direct', nodes: data.dependencies.map(e => node(e, false)) },
      { label: 'Referencing configuration', relation: 'direct', nodes: data.consumers.map(e => node(e, true)) },
    ],
    note: 'Partial configuration reference coverage. References are not authentication order, successful login, effective membership, or MFA enforcement. A missing reference does not prove the device lacks it.',
  }
}
export function securityProfileRelationshipModel(row: ReportRow, section = ''): RelationshipModel {
  const rootId = text(row.object_id)
  const groups: RelationshipGroup[] = []
  function configured(edge: ReportRow, incoming: boolean): RelationshipNode {
    const state = resolution(edge.status)
    const link = state === 'resolved' ? target(edge.object_id, edge.section) : undefined
    return { label: text(edge.name) || 'Name not reported', detail: join(human(edge.section), edge.scope, edge.status),
      status: state, target: link,
      evidence: { sourceId: incoming ? link?.id ?? '' : rootId, targetId: incoming ? rootId : link?.id,
        field: incoming ? 'profile group membership' : 'profile assignment', direction: incoming ? 'incoming' : 'outgoing' } }
  }
  if (Array.isArray(row.profile_dependencies)) groups.push({ label: 'Assigned profiles', relation: 'direct', nodes: records(row.profile_dependencies).map(e => configured(e, false)) })
  if (Array.isArray(row.referencing_profile_groups)) groups.push({ label: 'Referencing profile groups', relation: 'direct', nodes: records(row.referencing_profile_groups).map(e => configured(e, true)) })
  const policies = records(row.referencing_policies)
  function policy(edge: ReportRow, indirect: boolean): RelationshipNode {
    const assignments = Array.isArray(edge.assignments) ? edge.assignments.map(text).filter(Boolean).join(' + ') : ''
    // The projected policy status is enabled/disabled, not reference resolution.
    return { label: text(edge.name) || 'Policy', detail: join(human(edge.section), edge.scope, assignments, edge.status ? 'Configured state: ' + text(edge.status) : ''),
      status: status(edge.status), target: target(edge.object_id, edge.section),
      evidence: indirect ? undefined : { sourceId: text(edge.object_id), targetId: rootId, field: 'direct profile assignment', direction: 'incoming' } }
  }
  if (Array.isArray(row.referencing_policies)) {
    groups.push({ label: 'Direct policy assignments', relation: 'direct', nodes: policies.filter(e => Array.isArray(e.assignments) && e.assignments.includes('Direct')).map(e => policy(e, false)) })
    groups.push({ label: 'Policies via profile groups', relation: 'indirect', nodes: policies.filter(e => Array.isArray(e.assignments) && e.assignments.includes('Profile Group')).map(e => policy(e, true)) })
    const other = policies.filter(e => !Array.isArray(e.assignments) || !e.assignments.some(a => a === 'Direct' || a === 'Profile Group'))
    if (other.length) groups.push({ label: 'Other reported policy associations', relation: 'associated', nodes: other.map(e => policy(e, true)) })
  }
  if (!groups.length) groups.push({ label: 'Profile references', relation: 'direct', nodes: [] })
  return { root: { label: text(row.name ?? row.policy_name ?? row.policy_id) || 'Selected configuration',
    detail: join(human(section), row.vdom ?? row.scope, row.usage_status, row.reference_coverage) },
    groups, layout: 'dependency',
    note: 'Configured profile assignments only. A policy may appear in both assignment groups; the reported policy count is deduplicated. Indirect paths are not inferred. No runtime inspection, effective enforcement or safe deletion is established.' }
}
