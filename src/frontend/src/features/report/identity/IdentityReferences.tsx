import { useEffect, useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchIdentityReferences, type IdentityReference } from '../../source/sourceApi'
import { fieldLabel } from '../presentation/columns'
import styles from './Identity.module.css'

type ReferenceData = Awaited<ReturnType<typeof fetchIdentityReferences>>

function ReferenceList({ title, rows, navigate }: {
  title: string
  rows: IdentityReference[]
  navigate?: (id: string, section: string) => void
}) {
  if (!rows.length) return null
  return <section>
    <h5>{title}</h5>
    <ul className={styles.referenceList}>
      {rows.map(({ configured_name, object_id, section, reference_field, resolution_status, scope }, index) =>
        <li key={index}>
          {navigate && object_id && section
            ? <button type="button" className="text-button" onClick={() => navigate(object_id, section)}>{configured_name}</button>
            : <strong>{configured_name}</strong>}
          <span> · {[section && fieldLabel(section), scope, fieldLabel(reference_field), resolution_status].filter(Boolean).join(' · ')}</span>
        </li>)}
    </ul>
  </section>
}

export function IdentityReferences({ vendor, source, subsection, objectId, count, occurrences, unresolved, navigate }: {
  vendor: 'fortigate' | 'palo_alto'
  source?: SourceEvidence | null
  subsection: string
  objectId: string
  count: number
  occurrences: number
  unresolved: number
  navigate?: (id: string, section: string) => void
}) {
  const [open, setOpen] = useState(false)
  const [state, setState] = useState<{ data?: ReferenceData; error?: boolean }>({})
  const [attempt, setAttempt] = useState(0)
  const loaded = Boolean(state.data)
  useEffect(() => {
    if (!open || !source || loaded) return
    const controller = new AbortController()
    fetchIdentityReferences(vendor, source, subsection, objectId, controller.signal)
      .then(data => { if (!controller.signal.aborted) setState({ data }) })
      .catch(() => { if (!controller.signal.aborted) setState({ error: true }) })
    return () => controller.abort()
  }, [open, source, vendor, subsection, objectId, loaded, attempt])

  return <details className="report-detail-group fw-expander" onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Configuration References ({count.toLocaleString()})</summary>
    <div className="fw-expander-body">
      <p>{count.toLocaleString()} referencing objects · {occurrences.toLocaleString()} occurrences · {unresolved.toLocaleString()} unresolved dependencies</p>
      <p className={styles.coverage}>Partial coverage. References missing from the backup may exist on the device.</p>
      {open && !source && <p>Reload the source configuration to inspect individual references.</p>}
      {open && source && !state.data && !state.error && <p role="status">Loading references…</p>}
      {state.error && <p role="alert">Could not load references. <button type="button" className="text-button" onClick={() => { setState({}); setAttempt(value => value + 1) }}>Retry</button></p>}
      {state.data && <div>
        <ReferenceList title="Configured dependencies" rows={state.data.dependencies} navigate={navigate} />
        <ReferenceList title="Where used" rows={state.data.consumers} navigate={navigate} />
        {!state.data.dependencies.length && !state.data.consumers.length && <p>No references found in the supported configuration fields.</p>}
      </div>}
    </div>
  </details>
}
