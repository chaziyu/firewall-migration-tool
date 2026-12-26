import { useState } from 'react'
import type { Address, Context } from './types'
import { useObjectAnalysis } from './useObjectAnalysis'
import { RelationshipViewer } from '../../relationships/RelationshipViewer'
import { combinedObjectRelationships } from '../../relationships/model'
import styles from './ObjectAnalysis.module.css'

type Props = { context: Context }

export function AddressLink({ context, row }: Props & { row: Address }) {
  return <div className={styles.object}>
    <button type="button" className={styles.link} onClick={() => context.onNavigateObject(row.object_id, 'addresses')}>{row.name}</button>
    <small>{row.normalized_value || row.address_kind}{row.scope_id ? ' · ' + row.scope_id : ''}</small>
  </div>
}

export function Pager({ offset, limit, more, change }: { offset: number; limit: number; more: boolean; change: (value: number) => void }) {
  return <div className={styles.controls}>
    <button type="button" className="secondary-button button-compact" disabled={!offset} onClick={() => change(Math.max(0, offset - limit))}>Previous</button>
    <span>Page {1 + Math.floor(offset / limit)}</span>
    <button type="button" className="secondary-button button-compact" disabled={!more} onClick={() => change(offset + limit)}>Next</button>
  </div>
}

export function Dependencies({ context, focus }: Props & { focus: string }) {
  const [offset, setOffset] = useState(0)
  const { data, error, retry } = useObjectAnalysis(context, 'usage', {
    focus, reference_offset: offset, limit: 1,
  })
  if (error) return <button type="button" onClick={retry}>{error} Retry</button>
  if (!data) return <span role="status">Loading references…</span>
  const item = data.results[0]
  if (!item) return <p role="status">Object unavailable.</p>
  const total = Math.max(item.direct_reference_occurrences, item.indirect_reference_occurrences ?? 0)
  const model = combinedObjectRelationships(item)
  const indirectTotal = item.indirect_reference_occurrences ?? item.indirect?.length ?? 0
  const distinctOwners = item.direct_count !== item.direct_reference_occurrences || item.indirect_count !== indirectTotal || (item.direct_count > 0 && item.indirect_count > 0)
  const notes = [
    !data.coverage.complete ? 'Reference coverage is incomplete.' : '',
    distinctOwners ? 'Reference occurrences may share an owner.' : '',
    indirectTotal ? 'Intermediate dependency paths are not reported.' : '',
    item.usage_status === 'unverified' ? 'Usage unverified.' : '',
    'No references found does not establish safe deletion.',
  ].filter(Boolean).join(' ')
  return <div>
    {distinctOwners && <p className={styles.note}>{item.direct_count} direct owners · {item.indirect_count} indirect owners</p>}
    <RelationshipViewer key={item.object_id} model={{ ...model, note: notes }} navigate={context.onNavigateObject}
      serverPage={{ offset, total, loading: false, change: setOffset }} />
  </div>
}
