import { useState } from 'react'
import { AddressLink, Dependencies, Pager } from './Results'
import { useObjectAnalysis } from './useObjectAnalysis'
import type { Context } from './types'
import styles from './ObjectAnalysis.module.css'

export function ObjectAnalysisDetails({ id, ...context }: Context & { id: string }) {
  const [open, setOpen] = useState(false)
  const [expanded, setExpanded] = useState({ direct: false, indirect: false })
  const [filter, setFilter] = useState('equal')
  const [offset, setOffset] = useState(0)
  const usage = useObjectAnalysis(context, 'usage', { focus: id }, open)
  const overlaps = useObjectAnalysis(context, 'overlaps', { focus: id, filter, offset, limit: 25 }, open)
  const row = usage.data?.results[0]
  const counts = overlaps.data?.summary
  return <details className="report-detail-group fw-card" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>Object Analysis</summary>
    {open && (usage.error || overlaps.error ? <button type="button" onClick={() => { usage.retry(); overlaps.retry() }}>Analysis failed. Retry</button>
      : !row ? <span role="status">{usage.data ? 'Object unavailable' : 'Loading references…'}</span>
      : <div className={styles.workspace}>
        {(['direct', 'indirect'] as const).map(field => <details key={field} onToggle={event => {
          const visible = event.currentTarget.open
          setExpanded(prev => ({ ...prev, [field]: visible }))
        }}>
          <summary>{field === 'direct' ? 'Direct references' : 'Indirect references'} · {row.usage_status === 'unverified' ? 'Unverified' : field === 'direct' ? row.direct_count : row.indirect_count}</summary>
          {expanded[field] && <Dependencies context={context} row={row} field={field} />}
        </details>)}
        <div className={styles.controls}>
          {Object.entries({ equal: 'Equivalent objects', containing: 'Containing networks', contained: 'Contained objects', partial_overlap: 'Partial overlaps' }).map(([key, label]) =>
            <button type="button" className="secondary-button" key={key} aria-pressed={filter === key} onClick={() => { setFilter(key); setOffset(0) }}>{label} · {counts?.[key] ?? '…'}</button>)}
        </div>
        <div className={styles.scroll}>{overlaps.data?.results.map(pair => {
          const other = pair.left.object_id === id ? pair.right : pair.left
          return other && <AddressLink context={context} row={other} key={other.object_id} />
        })}</div>
        {overlaps.data && (offset > 0 || overlaps.data.pagination.has_more) && <Pager offset={offset} limit={25} more={overlaps.data.pagination.has_more} change={setOffset} />}
      </div>)}
  </details>
}
