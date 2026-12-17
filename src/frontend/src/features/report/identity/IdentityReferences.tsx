import { useState } from 'react'
import { useRelationshipEvidence } from '../relationships/useRelationshipEvidence'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchIdentityReferences } from '../../source/sourceApi'
import { RelationshipViewer } from '../relationships/RelationshipViewer'
import { identityRelationshipModel } from '../relationships/identityProfileModel'
import styles from './Identity.module.css'

export function IdentityReferences({ vendor, source, subsection, objectId, name, scope, count, occurrences, unresolved, navigate }: {
  vendor: 'fortigate' | 'palo_alto'
  source?: SourceEvidence | null
  subsection: string
  objectId: string
  name: string
  scope?: string
  count: number
  occurrences: number
  unresolved: number
  navigate?: (id: string, section: string) => void
}) {
  const [open, setOpen] = useState(false)
  const { data, error, loading, retry } = useRelationshipEvidence(open, vendor, source, subsection, objectId, fetchIdentityReferences)

  return <details className="report-detail-group fw-expander" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Relationships · {count.toLocaleString()} referencing objects</summary>
    <div className="fw-expander-body">
      <p>{count.toLocaleString()} referencing objects · {occurrences.toLocaleString()} occurrences · {unresolved.toLocaleString()} unresolved dependencies</p>
      <p className={styles.coverage}>Partial coverage. References missing from the backup may exist on the device.</p>
      {open && !source && <p>Reload the source configuration to inspect individual references.</p>}
      {open && loading && <p role="status">Loading references…</p>}
      {open && error && <p role="alert">Could not load references. <button type="button" className="text-button" onClick={retry}>Retry</button></p>}
      {open && data && <RelationshipViewer key={objectId} model={identityRelationshipModel({ id: objectId, name, scope, section: subsection }, data)} navigate={navigate} />}
    </div>
  </details>
}
