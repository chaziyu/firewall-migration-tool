import { useState } from 'react'
import { fetchObjectAnalysis } from '../../source/sourceApi'
import type { SourceVendor } from '../../source/types'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import styles from './ObjectExplorer.module.css'

type AnalysisKind = 'duplicates' | 'overlaps' | 'usage' | 'migration_readiness'
type AnalysisResult = Record<string, unknown>

const ACTIONS: { key: AnalysisKind; label: string }[] = [
  { key: 'duplicates', label: 'Potential duplicates' },
  { key: 'overlaps', label: 'Address overlaps' },
  { key: 'usage', label: 'Usage coverage' },
  { key: 'migration_readiness', label: 'Migration readiness' },
]

export function ObjectAnalysisPanel({ vendor, sourceEvidence, onNavigateObject }: {
  vendor: SourceVendor
  sourceEvidence: SourceEvidence
  onNavigateObject: (objectId: string, section: string) => void
}) {
  const [active, setActive] = useState<AnalysisKind | null>(null)
  const [results, setResults] = useState<AnalysisResult[]>([])
  const [offset, setOffset] = useState(0)
  const [hasMore, setHasMore] = useState(false)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  async function run(kind: AnalysisKind, nextOffset = 0) {
    setActive(kind)
    setLoading(true)
    setError('')
    try {
      const result = await fetchObjectAnalysis(vendor, sourceEvidence, kind, { offset: nextOffset, limit: 100 })
      const rows = Array.isArray(result.results) ? result.results as AnalysisResult[] : []
      setResults(nextOffset ? (current) => [...current, ...rows] : rows)
      setOffset(nextOffset)
      setHasMore(result.has_more === true)
    } catch {
      setError('Analysis could not be loaded. Retry the request.')
    } finally {
      setLoading(false)
    }
  }

  function objectLink(id: unknown, label: unknown, key: string) {
    if (typeof id !== 'string' || !id) return null
    return <button className={styles.analysisLink} key={key} type="button" onClick={() => onNavigateObject(id, 'addresses')}>
      {typeof label === 'string' && label ? label : 'Open address'}
    </button>
  }

  return <details className={styles.analysisPanel}>
    <summary>Advanced analysis</summary>
    <p className={styles.analysisNote}>Static checks use the current source snapshot. A finding does not recommend deleting an object.</p>
    <div className={styles.analysisActions}>
      {ACTIONS.map((action) => <button key={action.key} type="button" className="secondary-button button-compact"
        aria-pressed={active === action.key} disabled={loading} onClick={() => { setOffset(0); void run(action.key) }}>
        {action.label}
      </button>)}
    </div>
    {loading && <p role="status">Analyzing addresses…</p>}
    {error && <p role="alert">{error}</p>}
    {active === 'migration_readiness' && results.length > 0 && <p className={styles.analysisNote}>All results are unverified until the selected conversion planner provides object-level evidence.</p>}
    {active === 'usage' && results.length > 0 && <p className={styles.analysisNote}>Reference coverage is incomplete for this analysis. No object is marked unused.</p>}
    {results.length > 0 && <ul className={styles.analysisResults}>
      {results.map((item, index) => <li key={`${String(item.duplicate_kind ?? item.relation ?? item.object_id)}-${index}`}>
        {typeof item.duplicate_kind === 'string' && <><strong>{item.duplicate_kind.replaceAll('_', ' ')}</strong>{Array.isArray(item.object_ids) && item.object_ids.map((id, n) => objectLink(id, Array.isArray(item.names) ? item.names[n] : null, `${index}-${n}`))}</>}
        {typeof item.relation === 'string' && <><strong>{item.relation.replaceAll('_', ' ')}</strong>{objectLink(item.left_object_id, item.left_name, `${index}-left`)}{objectLink(item.right_object_id, item.right_name, `${index}-right`)}</>}
        {typeof item.usage_status === 'string' && <><strong>{item.usage_status.replaceAll('_', ' ')}</strong>{objectLink(item.object_id, item.object_id, `${index}-usage`)}</>}
        {typeof item.migration_readiness === 'string' && <><strong>{item.migration_readiness.replaceAll('_', ' ')}</strong>{objectLink(item.object_id, item.object_id, `${index}-readiness`)}</>}
      </li>)}
    </ul>}
    {active === 'overlaps' && hasMore && <button type="button" className="secondary-button button-compact" disabled={loading}
      onClick={() => void run('overlaps', offset + 100)}>Load more overlaps</button>}
    {active && !loading && !error && results.length === 0 && <p>No findings in this source snapshot.</p>}
  </details>
}
