import { RelationshipViewer } from '../relationships/RelationshipViewer'
import { groupRelationships } from '../relationships/model'

type RelationshipMember = {
  target_object_id?: string | null
  target_section?: string | null
  configured_name?: string
  reference_type?: string
  resolution_status?: string
  resolution_reason?: string | null
}

export function AddressGroupExplorer({ row, onNavigateObject }: {
  row: Record<string, unknown>
  onNavigateObject?: (objectId: string, section: string) => void
}) {
  const relationships = Array.isArray(row.relationship_members)
    ? row.relationship_members as RelationshipMember[]
    : []
  const exclusionsEnabled = row.exclusion_enabled === true
  const dynamic = row.membership_completeness === 'runtime_dependent'
  return <section className="report-detail-group" aria-label="Address group membership">
    <h4>Direct membership</h4>
    {dynamic && <p>Effective membership depends on runtime tags and is unavailable from this configuration alone.</p>}
    <p>
      {Number(row.configured_member_count ?? 0).toLocaleString()} configured members ·{' '}
      {Number(row.resolved_member_count ?? 0).toLocaleString()} resolved ·{' '}
      {Number(row.unresolved_member_count ?? 0).toLocaleString()} unresolved
    </p>
    {relationships.length > 0 && <details className="fw-expander"><summary>Relationship diagram</summary><RelationshipViewer model={groupRelationships(row)} navigate={onNavigateObject} /></details>}
    {relationships.length ? <ul>
      {relationships.map((edge, index) => {
        const excluded = edge.reference_type === 'group_exclusion'
        const canNavigate = edge.resolution_status === 'resolved' && edge.target_object_id && edge.target_section
        return <li key={`${edge.reference_type}-${edge.configured_name}-${index}`}>
          <span>{excluded ? `Excluded${exclusionsEnabled ? '' : ' (exclusion disabled)'}: ` : ''}</span>
          {canNavigate ? <button
            type="button"
            className="text-button"
            onClick={() => onNavigateObject?.(edge.target_object_id!, edge.target_section!)}
          >{edge.configured_name}</button> : <span>{edge.configured_name}</span>}
          <span className="fw-cell-muted"> · {edge.resolution_status ?? 'unverified'}</span>
          {edge.resolution_reason && <span className="fw-cell-muted"> — {edge.resolution_reason}</span>}
        </li>
      })}
    </ul> : <p>No direct member relationships were reported.</p>}
  </section>
}
