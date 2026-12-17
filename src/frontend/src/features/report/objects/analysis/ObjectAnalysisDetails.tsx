import { useState } from 'react'
import { AddressLink, Dependencies, Pager } from './Results'
import { useObjectAnalysis } from './useObjectAnalysis'
import type { Context } from './types'
import styles from './ObjectAnalysis.module.css'

export function ObjectAnalysisDetails({ id, mode, ...context }: Context & { id: string; mode?: 'references' | 'overlaps' }) {
  const [open, setOpen] = useState(false)
  const [expanded, setExpanded] = useState(false)
  const [filter, setFilter] = useState('equal')
  const [offset, setOffset] = useState(0)
  const usage = useObjectAnalysis(context, 'usage', { focus: id }, (open || mode === 'references') && mode !== 'overlaps')
  const overlaps = useObjectAnalysis(context, 'overlaps', { focus: id, filter, offset, limit: 25 }, (open || mode === 'overlaps') && mode !== 'references')
  const row = usage.data?.results[0]
  const counts = overlaps.data?.summary
  if (mode === 'references') return usage.error ? <button type="button" className="text-button" onClick={usage.retry}>Could not load references. Retry</button> : row ? <Dependencies context={context} row={row} field="direct" /> : <p role="status">{usage.data ? 'Object unavailable' : 'Loading references…'}</p>
  if (mode === 'overlaps') return <section className="report-detail-group">
    <h4>Address overlap analysis</h4>
    <div className={styles.controls}>{Object.entries({ equal: 'Equivalent objects', containing: 'Containing networks', contained: 'Contained objects', partial_overlap: 'Partial overlaps' }).map(([key, label]) => <button type="button" className="secondary-button button-compact" key={key} aria-pressed={filter === key} onClick={() => { setFilter(key); setOffset(0) }}>{label} · {counts?.[key] ?? '…'}</button>)}</div>
    {overlaps.error ? <button type="button" className="text-button" onClick={overlaps.retry}>Analysis failed. Retry</button> : !overlaps.data ? <p role="status">Loading overlap analysis…</p> : overlaps.data.results.length ? overlaps.data.results.map(pair => {
      const other = pair.left.object_id === id ? pair.right : pair.left
      return other && <AddressLink context={context} row={other} key={other.object_id} />
    }) : <p>No matching objects reported.</p>}
    {overlaps.data && (offset > 0 || overlaps.data.pagination.has_more) && <Pager offset={offset} limit={25} more={overlaps.data.pagination.has_more} change={setOffset} />}
  </section>
  return <details className="report-detail-group" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>Object Analysis</summary>
    {open && (usage.error || overlaps.error ? <button type="button" onClick={() => { usage.retry(); overlaps.retry() }}>Analysis failed. Retry</button>
      : !row ? <span role="status">{usage.data ? 'Object unavailable' : 'Loading references…'}</span>
      : <div className={styles.workspace}>
        <details onToggle={event => setExpanded(event.currentTarget.open)}>
          <summary>Relationships · {row.usage_status === 'unverified' ? 'Unverified' : row.direct_count + ' direct · ' + row.indirect_count + ' indirect'}</summary>
          {expanded && <Dependencies context={context} row={row} field="direct" />}
        </details>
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
