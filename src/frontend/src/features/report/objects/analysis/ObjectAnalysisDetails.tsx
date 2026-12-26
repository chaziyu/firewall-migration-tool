import { useState } from 'react'
import { AddressLink, Dependencies, Pager } from './Results'
import { useObjectAnalysis } from './useObjectAnalysis'
import type { Context } from './types'
import styles from './ObjectAnalysis.module.css'

const categories = { equal: 'Equivalent addresses', containing: 'Parent networks', contained: 'Contained addresses', partial_overlap: 'Partial overlaps' }

export function ObjectAnalysisDetails({ id, mode, ...context }: Context & { id: string; mode: 'references' | 'overlaps' }) {
  const [filter, setFilter] = useState<string | null>(null)
  const [offset, setOffset] = useState(0)
  const activeFilter = filter ?? 'equal'
  const overlaps = useObjectAnalysis(context, 'overlaps', { focus: id, filter: activeFilter, offset, limit: 25 }, mode === 'overlaps')
  const counts = overlaps.data?.summary
  const available = Object.entries(categories).filter(([key]) => counts?.[key] !== 0)
  const first = available.find(([key]) => (counts?.[key] ?? 0) > 0)?.[0]
  const redirect = mode === 'overlaps' && filter === null && counts?.equal === 0 && !!first && first !== activeFilter
  if (redirect && first) setFilter(first)
  if (mode === 'references') return <Dependencies context={context} focus={id} />
  const categoryLabel = categories[activeFilter as keyof typeof categories]
  return <section className="report-detail-group">
    {overlaps.error ? <button type="button" className="text-button" onClick={overlaps.retry}>Analysis failed. Retry</button> : !overlaps.data || redirect ? <p role="status">Loading related addresses…</p> : <>
      {available.length > 1 && <div className={styles.controls}>{available.map(([key, label]) => <button type="button" className="secondary-button button-compact" key={key} aria-pressed={activeFilter === key} onClick={() => { setFilter(key); setOffset(0) }}>{label} · {counts?.[key] ?? '…'}</button>)}</div>}
      {available.length > 0 && <h4 className={styles.groupTitle}>{categoryLabel}{counts?.[activeFilter] != null && <span>{counts[activeFilter]}</span>}</h4>}
      {overlaps.data.results.length ? overlaps.data.results.map(pair => {
        const other = pair.left.object_id === id ? pair.right : pair.left
        return other && <AddressLink context={context} row={other} key={other.object_id} />
      }) : <p role="status">No matching objects reported.</p>}
      {(offset > 0 || overlaps.data.pagination.has_more) && <Pager offset={offset} limit={25} more={overlaps.data.pagination.has_more} change={setOffset} />}
    </>}
    <p className="inspector-caption">Static address relationships within the same scope. Overlap alone does not indicate a policy conflict.</p>
  </section>
}
