import { useEffect, useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchIdentityReferences } from '../../source/sourceApi'
import { RelationshipViewer } from '../relationships/RelationshipViewer'
import { identityRelationshipModel } from '../relationships/identityProfileModel'
import styles from './Identity.module.css'

type ReferenceData = Awaited<ReturnType<typeof fetchIdentityReferences>>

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
  const [state, setState] = useState<{ source?: SourceEvidence; objectId?: string; subsection?: string; vendor?: string; data?: ReferenceData; error?: boolean }>({})
  const [attempt, setAttempt] = useState(0)
  const current = state.source === source && state.objectId === objectId && state.subsection === subsection && state.vendor === vendor ? state : undefined
  const loaded = Boolean(current?.data)
  useEffect(() => {
    if (!open || !source || loaded) return
    const controller = new AbortController()
    fetchIdentityReferences(vendor, source, subsection, objectId, controller.signal)
      .then(data => { if (!controller.signal.aborted) setState({ source, objectId, subsection, vendor, data }) })
      .catch(() => { if (!controller.signal.aborted) setState({ source, objectId, subsection, vendor, error: true }) })
    return () => controller.abort()
  }, [open, source, vendor, subsection, objectId, loaded, attempt])

  return <details className="report-detail-group fw-expander" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Relationships · {count.toLocaleString()} referencing objects</summary>
    <div className="fw-expander-body">
      <p>{count.toLocaleString()} referencing objects · {occurrences.toLocaleString()} occurrences · {unresolved.toLocaleString()} unresolved dependencies</p>
      <p className={styles.coverage}>Partial coverage. References missing from the backup may exist on the device.</p>
      {open && !source && <p>Reload the source configuration to inspect individual references.</p>}
      {open && source && !current?.data && !current?.error && <p role="status">Loading references…</p>}
      {open && current?.error && <p role="alert">Could not load references. <button type="button" className="text-button" onClick={() => { setState({}); setAttempt(value => value + 1) }}>Retry</button></p>}
      {open && current?.data && <RelationshipViewer key={objectId} model={identityRelationshipModel({ id: objectId, name, scope, section: subsection }, current.data)} navigate={navigate} />}
    </div>
  </details>
}
