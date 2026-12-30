import { useState } from 'react'
import { useRelationshipEvidence } from '../relationships/useRelationshipEvidence'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchIdentityReferences } from '../../source/sourceApi'
import { RelationshipViewer } from '../relationships/RelationshipViewer'
import { identityRelationshipModel } from '../relationships/identityProfileModel'
import styles from './Identity.module.css'

export function IdentityReferences({ vendor, source, subsection, objectId, name, scope, count, occurrences, unresolved, navigate, inline = false }: {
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
  inline?: boolean
}) {
  const [open, setOpen] = useState(false)
  const { data, error, loading, retry } = useRelationshipEvidence(inline || open, vendor, source, subsection, objectId, fetchIdentityReferences)

  const content = <div className="inspector-relationship-content">
      <p>{count.toLocaleString()} referencing objects · {occurrences.toLocaleString()} occurrences · {unresolved.toLocaleString()} unresolved dependencies</p>
      <p className={styles.coverage}>Partial coverage. References missing from the backup may exist on the device.</p>
      {(inline || open) && !source && <p>Reload the source configuration to inspect individual references.</p>}
      {(inline || open) && loading && <p role="status">Loading references…</p>}
      {(inline || open) && error && <p role="alert">Could not load references. <button type="button" className="text-button" onClick={retry}>Retry</button></p>}
      {(inline || open) && data && <RelationshipViewer key={objectId} model={identityRelationshipModel({ id: objectId, name, scope, section: subsection }, data)} navigate={navigate} />}
    </div>
  return inline ? content : <details className="report-detail-group ui-collapsible" onToggle={event => setOpen(event.currentTarget.open)}><summary className="ui-collapsible-summary"><span>Relationships · {count.toLocaleString()} referencing objects</span></summary><div className="ui-collapsible-body">{content}</div></details>
}
