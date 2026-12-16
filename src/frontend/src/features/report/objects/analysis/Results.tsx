import { useState, type ReactNode } from 'react'
import { useInspectorDialog } from '../../../../components/common/useInspectorDialog'
import drawerStyles from '../../../../components/common/InspectorDrawer.module.css'
import { DataTable } from '../../../../components/common/DataTable'
import { labels, type Address, type Context, type Duplicate, type Pair, type Query } from './types'
import { useObjectAnalysis } from './useObjectAnalysis'
import { ObjectReferences } from '../ObjectReferences'
import { RelationshipViewer } from '../../relationships/RelationshipViewer'
import { objectRelationships } from '../../relationships/model'
import styles from './ObjectAnalysis.module.css'

type Props = { context: Context }

function AnalysisInspector({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  const { mobile, resizing, dialogProps, resizeHandleProps } = useInspectorDialog({ onClose, resetKey: title })
  return <dialog {...dialogProps} className={`report-details fw-inspector-drawer${mobile ? ' report-details-mobile' : ''}${resizing ? ' ' + drawerStyles.resizing : ''}`} aria-label={title}>
    {resizeHandleProps && <button {...resizeHandleProps} className={drawerStyles.resizeHandle} />}
    <div className="finding-inspector-header"><div className="fw-drawer-title-block"><div className="fw-inspector-eyebrow">Address Analysis</div><h3>{title}</h3></div>
      <button data-close type="button" className="fw-drawer-close-btn" onClick={onClose} aria-label="Close details">×</button></div>
    <div className="finding-inspector-content" tabIndex={0}>{children}</div>
  </dialog>
}
export function AddressLink({ context, row }: Props & { row: Address }) {
  return <div className={styles.object}>
    <button type="button" className={styles.link} onClick={() => context.onNavigateObject(row.object_id, 'addresses')}>{row.name}</button>
    <small>{row.normalized_value || row.address_kind} · {row.scope_id}</small>
  </div>
}

export function Pager({ offset, limit, more, change }: { offset: number; limit: number; more: boolean; change: (value: number) => void }) {
  return <div className={styles.controls}>
    <button type="button" className="secondary-button button-compact" disabled={!offset} onClick={() => change(Math.max(0, offset - limit))}>Previous</button>
    <span>Page {1 + Math.floor(offset / limit)}</span>
    <button type="button" className="secondary-button button-compact" disabled={!more} onClick={() => change(offset + limit)}>Next</button>
  </div>
}

export function Dependencies({ context, row, field }: Props & { row?: Address; field: 'direct' | 'indirect' | 'uncertain' }) {
  const [offset, setOffset] = useState(0)
  const [view, setView] = useState<'diagram' | 'list'>('diagram')
  const { data, error, retry } = useObjectAnalysis(context, 'usage', {
    focus: row?.object_id, reference_offset: offset, uncertain: field === 'uncertain', limit: 1,
  })
  if (error) return <button type="button" onClick={retry}>{error} Retry</button>
  if (!data) return <span role="status">Loading references…</span>
  const item = data.results[0]
  const references = field === 'uncertain' ? data.coverage.evidence : item?.[field]
  const total = field === 'uncertain' ? data.coverage.uncertain : field === 'direct' ? item?.direct_reference_occurrences : item?.indirect_reference_occurrences
  if (!references?.length) return <small>No confirmed dependencies in this view.</small>
  return <div>
    {row && field !== 'uncertain' && <div className={styles.controls} role="group" aria-label="Reference view">
      <button type="button" className="secondary-button button-compact" aria-pressed={view === 'diagram'} onClick={() => setView('diagram')}>Diagram</button>
      <button type="button" className="secondary-button button-compact" aria-pressed={view === 'list'} onClick={() => setView('list')}>List</button>
    </div>}
    {row && field !== 'uncertain' && view === 'diagram'
      ? <RelationshipViewer key={row.object_id + field + offset} model={objectRelationships(row, references, field)} navigate={context.onNavigateObject} />
      : <div className={styles.scroll}><ObjectReferences row={{ incoming_references: references }} onNavigateObject={context.onNavigateObject} /></div>}
    {!data.coverage.complete && <p className={styles.note}>Reference coverage is incomplete.</p>}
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

const common = { wrapClassName: styles.table, virtualThreshold: 101 }
const addressValue = (row: Address) => row.normalized_value || row.address_kind
function compactScope(scope: string) {
  return scope.startsWith('vsys:') ? scope.split(':')[1] || scope : scope
}
export function UsageAnalysisTable({ context, rows }: Props & { rows: Address[] }) {
  const [selected, setSelected] = useState<{ row: Address; field: 'direct' | 'indirect' } | null>(null)
  function count(row: Address, field: 'direct' | 'indirect') {
    const value = field === 'direct' ? row.direct_count : row.indirect_count
    return value ? <button type="button" className={styles.link} aria-label={row.name + ' ' + field + ' references ' + value} onClick={() => setSelected({ row, field })}>{value}</button> : row.usage_status === 'unverified' ? '—' : '0'
  }
  return <><DataTable {...common} ariaLabel="Object Usage" rows={rows} rowKey={r => r.object_id} columns={[
    { key: 'name', label: 'Object', widthPx: 220, renderCell: row => <button className={styles.link} type="button" onClick={() => context.onNavigateObject(row.object_id, 'addresses')}>{row.name}</button> },
    { key: 'normalized_value', label: 'Address / Value', widthPx: 180, mono: true, cellText: addressValue },
    { key: 'usage_status', label: 'Usage Status', widthPx: 145, cellText: row => labels[row.usage_status] ?? row.usage_status },
    { key: 'direct_count', label: 'Direct', widthPx: 85, renderCell: row => count(row, 'direct') },
    { key: 'indirect_count', label: 'Indirect', widthPx: 85, renderCell: row => count(row, 'indirect') },
  ]} />{selected && <AnalysisInspector title={selected.row.name + ' · ' + selected.field + ' references'} onClose={() => setSelected(null)}><Dependencies key={selected.row.object_id + selected.field} context={context} row={selected.row} field={selected.field} /></AnalysisInspector>}</>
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
  const [selected, setSelected] = useState<Duplicate | null>(null)
  return <><DataTable {...common} ariaLabel="Potential Duplicates" rows={rows} rowKey={r => r.duplicate_kind + r.members[0].object_id} columns={[
    { key: 'duplicate_kind', label: 'Finding', widthPx: 190, cellText: r => labels[r.duplicate_kind] ?? r.duplicate_kind },
    { key: 'members', label: 'Address / Value', widthPx: 240, mono: true, cellText: r => [...new Set(r.members.map(addressValue))].join(', ') },
    { key: 'count', label: 'Objects', widthPx: 90, cellText: r => String(r.members.length), renderCell: r => <button type="button" className={styles.link} onClick={() => setSelected(r)}>{r.members.length} objects ›</button> },
    { key: 'scope_id', label: 'Scope', widthPx: 170, cellText: r => compactScope(r.scope_id), cellTitle: r => r.scope_id },
  ]} />{selected && <AnalysisInspector title={labels[selected.duplicate_kind] ?? selected.duplicate_kind} onClose={() => setSelected(null)}>
    <p>{selected.scope_id} · {selected.members.length} objects</p>
    <p className={styles.note}>Review references, interfaces and metadata before consolidating definitions.</p>
    <DuplicateMembers key={selected.members[0].object_id} context={context} rows={selected.members} />
  </AnalysisInspector>}</>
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

export function OverlapAnalysisTable({ context, rows, query }: Props & { rows: Pair[]; query: Query }) {
  const [selected, setSelected] = useState<Pair | null>(null)
  return <><DataTable {...common} ariaLabel="Address Overlaps" rows={rows} rowKey={r => r.left.object_id + r.right?.object_id} columns={[
    { key: 'relation', label: 'Relationship', widthPx: 150, cellText: row => labels[row.relation] ?? row.relation },
    { key: 'left', label: 'Address A', widthPx: 230, cellText: r => addressValue(r.left), cellTitle: r => r.left.name + ' · ' + addressValue(r.left), renderCell: r => <button type="button" className={styles.link} onClick={() => setSelected(r)}>{addressValue(r.left)}</button> },
    { key: 'right', label: query.filter === 'contains' ? 'Contained' : 'Address B', widthPx: 230, cellText: r => r.right ? addressValue(r.right) : String(r.count ?? 0), renderCell: r => <button type="button" className={styles.link} onClick={() => setSelected(r)}>{r.right ? addressValue(r.right) : (r.count ?? 0) + ' objects ›'}</button> },
    { key: 'scope', label: 'Scope', widthPx: 140, cellText: r => compactScope(r.left.scope_id), cellTitle: r => r.left.scope_id + (r.right ? ' · ' + r.right.scope_id : '') },
  ]} />{selected && <AnalysisInspector title={labels[selected.relation] ?? selected.relation} onClose={() => setSelected(null)}>
    <AddressLink context={context} row={selected.left} />
    {selected.right ? <AddressLink context={context} row={selected.right} /> : <Children context={context} parent={selected.left.object_id} query={query} />}
  </AnalysisInspector>}</>
}
