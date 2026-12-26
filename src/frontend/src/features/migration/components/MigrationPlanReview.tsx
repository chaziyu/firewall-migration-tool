import { useMemo, useState } from 'react'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { StatusText } from '../../../components/common/StatusText'
import { Button } from '../../../components/common/Button'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { useInspectorDialog } from '../../../components/common/useInspectorDialog'
import drawerStyles from '../../../components/common/InspectorDrawer.module.css'
import { migrationStatusTone } from '../presentation/workflowHelpers'
import { groupReviewItems, reviewClassification } from '../adapters/normalization'
import type { UnifiedResultItem } from '../adapters/contracts'
import styles from '../UnifiedMigrationWorkflow.module.css'

type PlanFilter = 'attention' | 'all' | 'ready' | 'reference'

const columns: DataTableColumn<UnifiedResultItem>[] = [
  { key: 'sourceName', label: 'Source', widthPx: 260, mono: true, cellText: item => item.sourceName + (item.scope ? ' (' + item.scope + ')' : '') },
  { key: 'targetName', label: 'Target', widthPx: 200, mono: true },
  { key: 'category', label: 'Category', widthPx: 150 },
  { key: 'disposition', label: 'Status', widthPx: 125, cellText: reviewClassification, renderCell: (item, _, text) => <StatusText tone={migrationStatusTone(text, item.disposition)}>{text}</StatusText> },
  { key: 'detail', label: 'Reason', widthKind: 'content', cellText: item => item.detail || '—' },
]

function PlanItemDetails({ item, onClose }: { item: UnifiedResultItem; onClose: () => void }) {
  const { dialogProps, resizeHandleProps, mobile, resizing } = useInspectorDialog({ onClose, resetKey: item })
  return <dialog {...dialogProps} aria-label={'Planned item: ' + item.sourceName}
    className={'report-details fw-inspector-drawer' + (mobile ? ' report-details-mobile' : '') + (resizing ? ' ' + drawerStyles.resizing : '')}>
    {resizeHandleProps && <button {...resizeHandleProps} className={drawerStyles.resizeHandle} />}
    <div className="finding-inspector-header">
      <div><div className="fw-inspector-eyebrow">Planned item</div><h3>{item.sourceName}</h3><p>{item.category}{item.scope ? ' · ' + item.scope : ''}</p></div>
      <Button type="button" variant="secondary" size="compact" iconOnly data-close onClick={onClose} aria-label="Close planned item" title="Close (Esc)">×</Button>
    </div>
    <div className="finding-inspector-content" tabIndex={0}>
      <section className="inspector-flat-section">
        <h4>Conversion decision</h4>
        <dl className="finding-details">
          <div className="fw-kv-row"><dt>Target</dt><dd>{item.targetName || '—'}</dd></div>
          <div className="fw-kv-row"><dt>Status</dt><dd>{reviewClassification(item)}</dd></div>
          <div className="fw-kv-row"><dt>Technical disposition</dt><dd>{item.disposition}</dd></div>
          <div className="fw-kv-row"><dt>Reason</dt><dd>{item.detail || '—'}</dd></div>
        </dl>
      </section>
      {item.attributes && <section className="inspector-flat-section"><h4>Settings &amp; dependencies</h4><pre className={styles.planAttributes}>{JSON.stringify(item.attributes, null, 2)}</pre></section>}
      {!!item.commands?.length && <section className="inspector-flat-section"><h4>Candidate commands</h4><pre className={styles.planAttributes}>{item.commands.join('\n')}</pre></section>}
    </div>
  </dialog>
}

export function MigrationPlanReview({ section, items, reviewCurrent, selectiveAvailable, selectedCategories, onSelectCategories, downloadingId, onExportCsv }: { section?: 'scope' | 'items'; items: UnifiedResultItem[]; reviewCurrent: boolean; selectiveAvailable: boolean; selectedCategories?: string[]; onSelectCategories: (categories: string[] | undefined) => void; downloadingId?: string | null; onExportCsv?: (rows: UnifiedResultItem[]) => void }) {
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState<PlanFilter>(section === 'items' ? 'attention' : 'all')
  const [category, setCategory] = useState('')
  const [selected, setSelected] = useState<UnifiedResultItem | null>(null)
  const categories = useMemo(() => [...new Set(items.map(item => item.category))].sort(), [items])
  const filteredRecords = useMemo(() => {
    const q = query.trim().toLowerCase()
    return items.filter(item => {
      const status = reviewClassification(item)
      return (filter === 'all' || (filter === 'ready' ? status === 'Ready' : filter === 'reference' ? status === 'Reference only' : status === 'Needs input' || status === 'Manual'))
        && (!category || item.category === category)
        && (!q || [item.category, item.sourceName, item.targetName, item.scope, item.disposition, status, item.detail, item.reviewGroup?.name].some(v => v?.toLowerCase().includes(q)))
    })
  }, [items, query, filter, category])
  const filtered = useMemo(() => groupReviewItems(filteredRecords), [filteredRecords])
  const readyCategories = useMemo(() => {
    const counts = new Map<string, number>()
    // Preserve the existing selective-approval eligibility semantics.
    for (const item of items) if (['CREATE', 'CONFIGURE', 'REUSE'].includes(item.disposition)) counts.set(item.category, (counts.get(item.category) ?? 0) + 1)
    return [...counts.entries()]
  }, [items])
  const selectedItem = selected && filtered.includes(selected) ? selected : null
  return (
    <section className={styles.card} aria-label={section === 'scope' ? 'Conversion scope' : 'Planned items'}>
      {section !== 'items' && <>
        <h4 className={styles.cardTitle}>Conversion scope</h4>
        {selectiveAvailable && readyCategories.length > 0 ? <>
          <div className={styles.toolbar}>
            <label><input type="radio" name="migration-scope" checked={selectedCategories === undefined} onChange={() => onSelectCategories(undefined)} /> All eligible</label>
            <label><input type="radio" name="migration-scope" checked={selectedCategories !== undefined} onChange={() => onSelectCategories([])} /> Select categories</label>
          </div>
          {selectedCategories !== undefined && <>
            <div className={styles.globalGrid}>{readyCategories.map(([name, count]) => <label key={name}><input type="checkbox" checked={selectedCategories.includes(name)} onChange={e => onSelectCategories(e.target.checked ? [...selectedCategories, name] : selectedCategories.filter(value => value !== name))} /> {name} ({count})</label>)}</div>
            <p className={styles.muted}>Required dependencies and atomic approval groups may add items. Selected output is a partial candidate, not a replacement firewall configuration.</p>
          </>}
        </> : <p className={styles.muted}>{selectiveAvailable ? 'No eligible categories in this plan.' : 'This pair exports the full candidate; selective approval is not available.'}</p>}
      </>}
      {section !== 'scope' && <>
        {!reviewCurrent && section === undefined && <p className={styles.reviewText}>Revalidate changed inputs before generating.</p>}
        <FilterToolbar query={query} onQueryChange={setQuery} placeholder="Filter planned items…" resultCount={filtered.reduce((n, row) => n + (row.sourceRecordCount ?? 1), 0)} totalCount={items.length}
          filters={<>
            <select className={styles.categorySelect} aria-label="Plan status" value={filter} onChange={e => setFilter(e.target.value as PlanFilter)}>
              <option value="attention">Action required</option><option value="ready">Ready</option><option value="reference">Reference only</option><option value="all">All statuses</option>
            </select>
            <select className={styles.categorySelect} aria-label="Plan category" value={category} onChange={e => setCategory(e.target.value)}>
              <option value="">All categories</option>{categories.map(name => <option key={name} value={name}>{name}</option>)}
            </select>
          </>}
          actions={<Button type="button" variant="secondary" size="compact" aria-label="Download planned review CSV"
            disabled={!onExportCsv || !reviewCurrent || !filteredRecords.length || Boolean(downloadingId)}
            title={!reviewCurrent ? 'Revalidate changed inputs before exporting' : 'Download all matching review records'}
            onClick={() => onExportCsv?.(filteredRecords)}>CSV</Button>} />
        {filtered.some(item => (item.sourceRecordCount ?? 1) > 1) && <p className={styles.muted}>Related source records are grouped; totals count original records. Select a row to inspect its evidence.</p>}
        <DataTable layout="fill" rows={filtered} columns={columns} rowKey={(_, index) => index} ariaLabel="Planned conversion items" resizable
          resetKey={JSON.stringify([query, filter, category])} selectedRow={selectedItem} onRowClick={setSelected} emptyMessage="No planned items match the current filter." />
        {selectedItem && <PlanItemDetails item={selectedItem} onClose={() => setSelected(null)} />}
      </>}
    </section>
  )
}
