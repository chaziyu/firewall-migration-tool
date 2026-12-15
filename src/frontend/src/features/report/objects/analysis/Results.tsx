import { useState } from 'react'
import { DataTable } from '../../../../components/common/DataTable'
import { labels, type Address, type Context, type Duplicate, type Pair, type Query } from './types'
import { useObjectAnalysis } from './useObjectAnalysis'
import { ObjectReferences } from '../ObjectReferences'
import styles from './ObjectAnalysis.module.css'

type Props = { context: Context }
export function AddressLink({ context, row }: Props & { row: Address }) {
  return <div className={styles.object}>
    <button type="button" className={styles.link} onClick={() => context.onNavigateObject(row.object_id, 'addresses')}>{row.name}</button>
    <small>{row.normalized_value || row.address_kind} · {row.scope_id}</small>
  </div>
}

export function Pager({ offset, limit, more, change }: { offset: number; limit: number; more: boolean; change: (value: number) => void }) {
  return <div className={styles.controls}>
    <button type="button" className="secondary-button" disabled={!offset} onClick={() => change(Math.max(0, offset - limit))}>Previous</button>
    <span>Page {1 + Math.floor(offset / limit)}</span>
    <button type="button" className="secondary-button" disabled={!more} onClick={() => change(offset + limit)}>Next</button>
  </div>
}

export function Dependencies({ context, row, field }: Props & { row?: Address; field: 'direct' | 'indirect' | 'uncertain' }) {
  const [offset, setOffset] = useState(0)
  const { data, error, retry } = useObjectAnalysis(context, 'usage', {
    focus: row?.object_id, reference_offset: offset, uncertain: field === 'uncertain', limit: 1,
  })
  if (error) return <button type="button" onClick={retry}>{error} Retry</button>
  if (!data) return <span role="status">Loading references…</span>
  const item = data.results[0]
  const references = field === 'uncertain' ? data.coverage.evidence : item?.[field]
  const total = field === 'uncertain' ? data.coverage.uncertain : field === 'direct' ? item?.direct_reference_occurrences : item?.indirect_reference_occurrences
  if (!references?.length) return <small>No confirmed dependencies in this view.</small>
  return <div className={styles.scroll}>
    <ObjectReferences row={{ incoming_references: references }} onNavigateObject={context.onNavigateObject} />
    {total && total > 50 && <Pager offset={offset} limit={50} more={offset + 50 < total} change={setOffset} />}
  </div>
}

export function UncertainEvidence({ context }: Props) {
  const [open, setOpen] = useState(false)
  return <details onToggle={event => setOpen(event.currentTarget.open)}>
    <summary>Inspect uncertain references</summary>
    {open && <Dependencies context={context} field="uncertain" />}
  </details>
}

function Count({ context, row, field }: Props & { row: Address; field: 'direct' | 'indirect' }) {
  const [open, setOpen] = useState(false)
  const count = field === 'direct' ? row.direct_count : row.indirect_count
  if (!count) return row.usage_status === 'unverified' ? '—' : '0'
  return <>
    <button type="button" className={styles.link} aria-expanded={open} aria-label={row.name + ' ' + field + ' references ' + count}
      title={field === 'direct' ? row.direct_reference_occurrences + ' occurrences' : 'Unique indirect owners'}
      onClick={() => setOpen(!open)}>{count}</button>
    {open && <Dependencies context={context} row={row} field={field} />}
  </>
}

const common = { wrapRows: true, wrapClassName: styles.table, virtualThreshold: 101 }
export function UsageAnalysisTable({ context, rows }: Props & { rows: Address[] }) {
  return <DataTable {...common} ariaLabel="Object Usage" rows={rows} rowKey={r => r.object_id} columns={[
    { key: 'name', label: 'Object', renderCell: row => <AddressLink context={context} row={row} /> },
    { key: 'direct_count', label: 'Direct', headerTitle: 'Unique direct owners. Select a number to see occurrences.', renderCell: row => <Count context={context} row={row} field="direct" /> },
    { key: 'indirect_count', label: 'Indirect', renderCell: row => <Count context={context} row={row} field="indirect" /> },
    { key: 'usage_status', label: 'Usage Status', renderCell: row => labels[row.usage_status] },
  ]} />
}

function DuplicateMembers({ context, rows }: Props & { rows: Address[] }) {
  const [offset, setOffset] = useState(0)
  return <div className={styles.scroll}>
    {rows.slice(offset, offset + 25).map(row => <div key={row.object_id}>
      <AddressLink context={context} row={row} />
      <small>{row.address_kind} · {row.associated_interface || 'No associated interface'} · {row.usage_status === 'unverified' ? 'Unverified' : row.direct_count + ' direct'}</small>
    </div>)}
    {rows.length > 25 && <Pager offset={offset} limit={25} more={offset + 25 < rows.length} change={setOffset} />}
  </div>
}

export function DuplicateAnalysisTable({ context, rows }: Props & { rows: Duplicate[] }) {
  return <DataTable {...common} ariaLabel="Potential Duplicates" rows={rows} rowKey={r => r.duplicate_kind + r.members[0].object_id} columns={[
    { key: 'duplicate_kind', label: 'Finding', renderCell: r => labels[r.duplicate_kind] },
    { key: 'members', cellText: r => r.members.length + ' objects', label: 'Objects and address values', renderCell: r => <DuplicateMembers context={context} rows={r.members} /> },
    { key: 'scope_id', label: 'Scope' },
    { key: 'count', label: 'Count', cellText: r => String(r.members.length) },
  ]} />
}

function Children({ context, query, parent }: Props & { query: Query; parent: string }) {
  const [offset, setOffset] = useState(0)
  const { data, error, retry } = useObjectAnalysis(context, 'overlaps', { ...query, parent, offset, limit: 25 })
  if (error) return <button type="button" onClick={retry}>{error} Retry</button>
  if (!data) return <span role="status">Loading members…</span>
  return <div className={styles.scroll}>
    {data.results.map(r => r.right && <AddressLink key={r.right.object_id} context={context} row={r.right} />)}
    <Pager offset={offset} limit={25} more={data.pagination.has_more} change={setOffset} />
  </div>
}

function ContainmentExplorer({ context, row, query }: Props & { row: Pair; query: Query }) {
  const [open, setOpen] = useState(false)
  return <details className="fw-card" onToggle={e => setOpen(e.currentTarget.open)}>
    <summary>{row.left.name} · {row.left.normalized_value} · {row.left.scope_id} · {row.count} contained</summary>
    {open && <><AddressLink context={context} row={row.left} /><Children context={context} parent={row.left.object_id} query={query} /></>}
  </details>
}

export function OverlapAnalysisTable({ context, rows, query }: Props & { rows: Pair[]; query: Query }) {
  if (query.filter === 'contains') return <div className={styles.table}>{rows.map(row =>
    <ContainmentExplorer key={row.left.object_id} context={context} row={row} query={query} />)}</div>
  return <DataTable {...common} ariaLabel="Address Overlaps" rows={rows} rowKey={r => r.left.object_id + r.right?.object_id} columns={[
    { key: 'left', cellText: r => r.left.name, label: 'Object A', renderCell: row => <AddressLink context={context} row={row.left} /> },
    { key: 'relation', label: 'Relationship', renderCell: row => labels[row.relation] },
    { key: 'right', cellText: r => r.right?.name ?? '', label: 'Object B', renderCell: row => row.right && <AddressLink context={context} row={row.right} /> },
  ]} />
}
