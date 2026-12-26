import { useState } from 'react'
import { useRelationshipEvidence } from './useRelationshipEvidence'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchPolicyRelationships } from '../../source/sourceApi'
import type { ReportRow } from '../reportFormatting'
import { RelationshipViewer } from './RelationshipViewer'
import { natMappings, needsReferenceEvidence, policyRelationshipModel } from './policyModel'
import styles from './RelationshipViewer.module.css'
import { routePath, routeRelationshipModel } from './routeModel'
import { RouteEvidencePath } from './RouteEvidencePath'
import { isSystemRelationshipSection, systemRelationshipModel } from './systemModel'

export function RelationshipInspector({ vendor, section, row, sourceEvidence, navigate, inline = false }: {
  vendor: 'fortigate' | 'palo_alto'; section: string; row: ReportRow; sourceEvidence?: SourceEvidence | null
  navigate?: (id: string, section: string) => void
  inline?: boolean
}) {
  const [open, setOpen] = useState(false)
  const id = typeof row.object_id === 'string' ? row.object_id : ''
  const system = isSystemRelationshipSection(vendor, section)
  const needsEvidence = needsReferenceEvidence(vendor, section)
  const { data, error, loading, retry } = useRelationshipEvidence((inline || open) && needsEvidence, vendor, sourceEvidence, section, id, fetchPolicyRelationships)
  const edges = data?.edges ?? []
  const content = (inline || open) && <>
      {section === 'routes' && <RouteEvidencePath steps={routePath(vendor, row)} />}
      {natMappings(vendor, section, row).map((map, i) => <section key={i} className={styles.translation} aria-label={map.label}>
        <h4>{section === 'vips' ? 'Destination NAT' : map.label}</h4>
        <div className={styles.mapping}><div><small>{section === 'vips' ? 'External address' : 'Original / match'}</small><strong>{map.original}</strong></div>
          <span aria-hidden="true">→</span><div><small>{section === 'vips' ? 'Mapped address' : 'Configured target'}</small><strong>{map.translated}</strong></div></div>
        {map.detail && <p className={styles.note}>{map.detail}</p>}
        {needsEvidence && (!id || !sourceEvidence || loading || error) && <p className={styles.note}>Configured mapping only; effective translation is not evaluated.</p>}
      </section>)}
      {system && <RelationshipViewer key={id + ':' + section} model={systemRelationshipModel(vendor, section, row, edges)} navigate={navigate} />}
      {needsEvidence && (!id || !sourceEvidence) ? <p role="status">Scoped reference evidence is unavailable for this record.</p>
        : loading ? <p role="status">Loading relationship evidence…</p>
        : error ? <div role="alert"><p>{error}</p><button type="button" className="secondary-button button-compact" onClick={retry}>Retry</button></div>
        : system ? null : <RelationshipViewer key={id + ':' + section} model={section === 'routes' ? routeRelationshipModel(vendor, row, edges) : policyRelationshipModel(vendor, section, row, edges)} navigate={navigate} />}
    </>
  return inline ? content : <details className="report-detail-group fw-expander" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>{system ? (section.startsWith('ha_config') ? 'HA relationships' : 'Management access relationships') : 'Relationships'}</summary>{content}
  </details>
}
