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
  const dynamic = row.membership_completeness === 'runtime_dependent'
  return <section className="report-detail-group" aria-label="Address group membership">
    <h4>Direct membership</h4>
    {dynamic && <p>Effective membership depends on runtime tags and is unavailable from this configuration alone.</p>}
    <p>
      {Number(row.configured_member_count ?? 0).toLocaleString()} configured members ·{' '}
      {Number(row.resolved_member_count ?? 0).toLocaleString()} resolved ·{' '}
      <span className={Number(row.unresolved_member_count ?? 0) > 0 ? 'inventory-tone-warn' : undefined}>{Number(row.unresolved_member_count ?? 0).toLocaleString()} unresolved</span>
    </p>
    {relationships.length > 0
      ? <RelationshipViewer key={String(row.object_id ?? row.name ?? '') + ':' + String(row.scope ?? row.vdom ?? '')} model={groupRelationships(row)} navigate={onNavigateObject} />
      : <p>No direct member relationships were reported.</p>}
  </section>
}
