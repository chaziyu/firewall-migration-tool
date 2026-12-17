import { useEffect, useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchPolicyRelationships } from '../../source/sourceApi'
import type { ReportRow } from '../reportFormatting'
import { RelationshipViewer } from './RelationshipViewer'
import { natMappings, needsReferenceEvidence, policyRelationshipModel, type ReferenceEdge } from './policyModel'
import styles from './RelationshipViewer.module.css'
import { routePath, routeRelationshipModel } from './routeModel'
import { RouteEvidencePath } from './RouteEvidencePath'
import { isSystemRelationshipSection, systemRelationshipModel } from './systemModel'

export function PolicyRelationships({ vendor, section, row, sourceEvidence, navigate }: {
  vendor: 'fortigate' | 'palo_alto'; section: string; row: ReportRow; sourceEvidence?: SourceEvidence | null
  navigate?: (id: string, section: string) => void
}) {
  const [open, setOpen] = useState(false)
  const [retry, setRetry] = useState(0)
  const [result, setResult] = useState<{ source: SourceEvidence; id: string; retry: number; edges?: ReferenceEdge[]; error?: string }>()
  const id = typeof row.object_id === 'string' ? row.object_id : ''
  const system = isSystemRelationshipSection(vendor, section)
  const needsEvidence = needsReferenceEvidence(vendor, section)
  const active = result?.source === sourceEvidence && result?.id === id && result?.retry === retry ? result : undefined
  useEffect(() => {
    if (!open || !needsEvidence || !id || !sourceEvidence || active) return
    const controller = new AbortController()
    fetchPolicyRelationships(vendor, sourceEvidence, section, id, controller.signal).then(data => {
      if (!controller.signal.aborted) setResult({ source: sourceEvidence, id, retry, edges: data.edges })
    }).catch(error => {
      if (!controller.signal.aborted) setResult({ source: sourceEvidence, id, retry, error: error instanceof Error ? error.message : 'Relationship request failed.' })
    })
    return () => controller.abort()
  }, [open, needsEvidence, id, sourceEvidence, active, retry, vendor, section])
  return <details className="report-detail-group fw-expander" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>{system ? (section.startsWith('ha_config') ? 'HA relationships' : 'Management access relationships') : 'Relationships'}</summary>
    {open && <>
      {section === 'routes' && <RouteEvidencePath steps={routePath(vendor, row)} />}
      {natMappings(vendor, section, row).map((map, i) => <section key={i} className={styles.translation} aria-label={map.label}>
        <h4>{map.label}</h4>
        <div className={styles.mapping}><div><small>Original / configured match</small><strong>{map.original}</strong></div>
          <span aria-hidden="true">→</span><div><small>Translation / configured target</small><strong>{map.translated}</strong></div></div>
        {map.detail && <p className={styles.note}>{map.detail}</p>}
        <p className={styles.note}>Configured mapping only; effective translation is not evaluated.</p>
      </section>)}
      {system && <RelationshipViewer key={id + ':' + section + ':' + (active?.edges ? 'loaded' : 'configuration')} model={systemRelationshipModel(vendor, section, row, active?.edges ?? [])} navigate={navigate} />}
      {needsEvidence && (!id || !sourceEvidence) ? <p role="status">Scoped reference evidence is unavailable for this record.</p>
        : needsEvidence && !active ? <p role="status">Loading relationship evidence…</p>
        : active?.error ? <div role="alert"><p>{active.error}</p><button type="button" className="secondary-button button-compact" onClick={() => setRetry(n => n + 1)}>Retry</button></div>
        : system ? null : <RelationshipViewer key={id + ':' + section} model={section === 'routes' ? routeRelationshipModel(vendor, row, active?.edges ?? []) : policyRelationshipModel(vendor, section, row, active?.edges ?? [])} navigate={navigate} />}
    </>}
  </details>
}
