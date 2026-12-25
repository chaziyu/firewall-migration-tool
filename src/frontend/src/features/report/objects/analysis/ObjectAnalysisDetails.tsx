import { useState } from 'react'
import { AddressLink, Dependencies, Pager } from './Results'
import { useObjectAnalysis } from './useObjectAnalysis'
import type { Context } from './types'
import styles from './ObjectAnalysis.module.css'

export function ObjectAnalysisDetails({ id, mode, ...context }: Context & { id: string; mode: 'references' | 'overlaps' }) {
  const [filter, setFilter] = useState('equal')
  const [offset, setOffset] = useState(0)
  const overlaps = useObjectAnalysis(context, 'overlaps', { focus: id, filter, offset, limit: 25 }, mode === 'overlaps')
  const counts = overlaps.data?.summary
  if (mode === 'references') return <Dependencies context={context} focus={id} />
  return <section className="report-detail-group">
    <h4>Related addresses</h4>
    <p className="inspector-caption">Static address relationships within the same scope. Overlap alone does not indicate a policy conflict.</p>
    <div className={styles.controls}>{Object.entries({ equal: 'Same range', containing: 'Containing networks', contained: 'Contained objects', partial_overlap: 'Partial overlaps' }).map(([key, label]) => <button type="button" className="secondary-button button-compact" key={key} aria-pressed={filter === key} onClick={() => { setFilter(key); setOffset(0) }}>{label} · {counts?.[key] ?? '…'}</button>)}</div>
    {overlaps.error ? <button type="button" className="text-button" onClick={overlaps.retry}>Analysis failed. Retry</button> : !overlaps.data ? <p role="status">Loading related addresses…</p> : overlaps.data.results.length ? overlaps.data.results.map(pair => {
      const other = pair.left.object_id === id ? pair.right : pair.left
      return other && <AddressLink context={context} row={other} key={other.object_id} />
    }) : <p role="status">No matching objects reported.</p>}
    {overlaps.data && (offset > 0 || overlaps.data.pagination.has_more) && <Pager offset={offset} limit={25} more={overlaps.data.pagination.has_more} change={setOffset} />}
  </section>
}
