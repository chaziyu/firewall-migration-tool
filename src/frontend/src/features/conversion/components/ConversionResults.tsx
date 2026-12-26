import { useMemo, useState } from 'react'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { StatusText, type StatusTone } from '../../../components/common/StatusText'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { TabBar } from '../../../components/templates/TabBar'
import type { ConversionItem, ConversionItemStatus } from '../types'

const STATUS_LABELS: Record<ConversionItemStatus, string> = {
  converted: 'Converted', needs_input: 'Needs input', blocked: 'Blocked', excluded: 'Excluded',
}
const STATUS_TONES: Record<ConversionItemStatus, StatusTone> = {
  converted: 'neutral', needs_input: 'warn', blocked: 'deny', excluded: 'muted',
}
export function conversionLabel(value: string) {
  return value.replace(/[_-]+/g, ' ').replace(/^./, letter => letter.toUpperCase())
}
const COLUMNS: DataTableColumn<ConversionItem>[] = [
  { key: 'source_name', label: 'Name', widthPx: 220, cellText: row => row.source_name },
  { key: 'source_kind', label: 'Type', widthPx: 130, cellText: row => conversionLabel(row.source_kind || row.family) },
  { key: 'source_scope', label: 'Scope', widthPx: 110, cellText: row => row.source_scope || '—' },
  { key: 'target_name', label: 'Target', widthPx: 220, cellText: row => row.target_name || '—' },
  { key: 'status', label: 'Status', widthPx: 130, cellText: row => STATUS_LABELS[row.status],
    renderCell: row => <StatusText tone={STATUS_TONES[row.status]}>{STATUS_LABELS[row.status]}</StatusText> },
]

export function ConversionResults({ items, onSelect }: { items: ConversionItem[]; onSelect: (item: ConversionItem) => void }) {
  const [family, setFamily] = useState('')
  const [status, setStatus] = useState<ConversionItemStatus | 'all'>('all')
  const [query, setQuery] = useState('')
  const groups = useMemo(() => {
    const counts = new Map<string, number>()
    for (const item of items) counts.set(item.family, (counts.get(item.family) ?? 0) + 1)
    return [...counts].map(([id, count]) => ({ id, label: conversionLabel(id), count }))
  }, [items])
  const active = groups.some(group => group.id === family) ? family : groups[0]?.id ?? ''
  const familyItems = useMemo(() => items.filter(item => item.family === active), [items, active])
  const rows = useMemo(() => {
    const needle = query.trim().toLowerCase()
    return familyItems.filter(item => (status === 'all' || item.status === status) &&
      (!needle || [item.source_name, item.target_name, item.source_kind, item.source_scope, item.reason ?? ''].some(value => value.toLowerCase().includes(needle))))
  }, [familyItems, query, status])
  return <>
    {groups.length > 1 && <TabBar compact ariaLabel="Configuration families" tabs={groups} activeId={active} onChange={setFamily} />}
    <FilterToolbar query={query} onQueryChange={setQuery} placeholder="Filter configuration…" filters={
      <select aria-label="Conversion status" className="ui-compact-select" value={status} onChange={event => setStatus(event.target.value as typeof status)}>
        <option value="all">All statuses</option>
        {(Object.keys(STATUS_LABELS) as ConversionItemStatus[]).map(value => <option key={value} value={value}>{STATUS_LABELS[value]}</option>)}
      </select>
    }/>
    <DataTable rows={rows} columns={COLUMNS} rowKey={item => item.key} layout="fill" resizable
      totalCount={familyItems.length} resetKey={active} onRowClick={onSelect} ariaLabel="Converted configuration"
      emptyMessage={items.length ? 'No matching configuration.' : 'No conversion items are available.'} />
  </>
}
