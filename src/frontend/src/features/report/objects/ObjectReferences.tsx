import type { ReportRow } from '../reportPresentation'
import styles from './ObjectExplorer.module.css'

type Reference = {
  source_object_id?: string
  source_section?: string
  reference_type?: string
  reference_field?: string
  configured_name?: string
  resolution_status?: string
  resolution_reason?: string | null
}

export function ObjectReferences({ row, onNavigateObject }: {
  row: ReportRow
  onNavigateObject?: (objectId: string, section: string) => void
}) {
  const references = Array.isArray(row.incoming_references) ? row.incoming_references as Reference[] : []
  if (!references.length) return null
  return <section className="report-detail-group fw-card" aria-label="Where used">
    <h4>Where used <span className="fw-badge">{references.length}</span></h4>
    <ul className={styles.referenceList}>
      {references.map((edge, index) => <li key={`${edge.source_object_id ?? 'unknown'}-${index}`}>
        <span>{edge.reference_type?.replaceAll('_', ' ') ?? 'Reference'}: {edge.configured_name ?? String(row.name ?? '')}</span>
        <span className={styles.referenceStatus}>{edge.resolution_status ?? 'unverified'}</span>
        {edge.source_object_id && edge.source_section && onNavigateObject && <button className={styles.analysisLink} type="button"
          onClick={() => onNavigateObject(edge.source_object_id!, edge.source_section!)}>
          Open {edge.source_section === 'policies' ? 'policy' : edge.source_section.replaceAll('_', ' ').replace(/s$/, '')}
        </button>}
        {edge.resolution_reason && <small>{edge.resolution_reason}</small>}
      </li>)}
    </ul>
  </section>
}
