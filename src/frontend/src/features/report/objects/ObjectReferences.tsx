import { referenceReviewTone, type ReportRow } from '../reportFormatting'
import styles from './ObjectExplorer.module.css'

type Reference = {
  source_name?: string
  scope_id?: string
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
  return <section className="report-detail-group" aria-label="Where used">
    <h4>Where used ({references.length})</h4>
    <ul className={styles.referenceList}>
      {references.map((edge, index) => <li key={`${edge.source_object_id ?? 'unknown'}-${index}`}>
        <span>{edge.source_name && [edge.source_name, edge.scope_id, edge.reference_field].filter(Boolean).join(" · ") + " — "}{edge.reference_type?.replaceAll('_', ' ') ?? 'Reference'}: {edge.configured_name ?? String(row.name ?? '')}</span>
        <span className={referenceReviewTone(edge.resolution_status ?? 'unverified') ? `${styles.referenceStatus} inventory-tone-warn` : styles.referenceStatus}>{edge.resolution_status ?? 'unverified'}</span>
        {edge.source_object_id && edge.source_section && onNavigateObject && <button className={styles.analysisLink} type="button"
          onClick={() => onNavigateObject(edge.source_object_id!, edge.source_section!)}>
          Open {edge.source_section === 'policies' ? 'policy' : edge.source_section.replaceAll('_', ' ').replace(/s$/, '')}
        </button>}
        {edge.resolution_reason && <small>{edge.resolution_reason}</small>}
      </li>)}
    </ul>
  </section>
}
