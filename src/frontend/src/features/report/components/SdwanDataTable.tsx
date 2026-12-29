import { useMemo, useState, type ReactNode } from 'react'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { ToolbarDisclosure } from '../../../components/templates/ToolbarDisclosure'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { buildTopologyConnectors, renderTopologyIdentity } from './TopologyIdentity'
import { groupSdwanTopologyRows } from '../presentation/sdwan'
import { downloadCsvRows, estimateColumnWidthPx } from '../presentation/columns'
import { inventoryCellTone, inventoryDisplayText, columnWidth, isMonoColumn } from '../reportFormatting'
import { ReportDetails } from '../ReportDetails'
import type { SdwanColumn, SdwanTableRow } from '../presentation/sdwan'

const hasTopologyIssue = (row: SdwanTableRow) =>
  ['Unresolved', 'Ambiguous'].includes(String(row.resolution))
  || (Array.isArray(row.issues) && row.issues.length > 0)

export function SdwanDataTable({
  title,
  columns,
  rows: sourceRows,
  emptyText,
  csvFilename,
  tree = false,
  onNavigateObject,
  scopeControls,
  viewControls,
  onOpenRouteLookup,
  initialSearch = '',
  selectionActions,
}: {
  title: string
  columns: SdwanColumn[]
  rows: SdwanTableRow[]
  emptyText: string
  csvFilename: string
  tree?: boolean
  onNavigateObject?: (id: string, section: string) => void
  scopeControls?: ReactNode
  viewControls?: ReactNode
  onOpenRouteLookup?: () => void
  initialSearch?: string
  selectionActions?: (row: SdwanTableRow) => ReactNode
}) {
  const [search, setSearch] = useState(initialSearch)
  const [searchCol, setSearchCol] = useState('__all__')
  const [sortCol, setSortCol] = useState<string | null>(null)
  const [sortAsc, setSortAsc] = useState(true)
  const [visibleColKeys, setVisibleColKeys] = useState<string[] | undefined>(undefined)
  const [selectedRow, setSelectedRow] = useState<SdwanTableRow | null>(null)
  const rows = useMemo(() => tree ? groupSdwanTopologyRows(sourceRows) : sourceRows, [tree, sourceRows])
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set(rows.filter(row => row.display_group).map(row => String(row.id))))
  const target = selectedRow?.target as { id?: string; section?: string } | undefined
  const parents = useMemo(() => new Map(rows.map(row => [String(row.id), String(row.parent_id ?? '')])), [rows])


  const visibleColumns = useMemo(() => {
    if (!visibleColKeys) return columns.filter(col => !col.optional)
    const active = columns.filter((col) => visibleColKeys.includes(col.key))
    return active.length ? active : columns
  }, [columns, visibleColKeys])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    let next = rows
    if (q) {
      next = rows.filter((row) => {
        if (searchCol !== '__all__') {
          return String(row[searchCol] ?? '').toLowerCase().includes(q)
        }
        return visibleColumns.some((col) => String(row[col.key] ?? '').toLowerCase().includes(q))
      })
    }
    if (tree) {
      if (q) {
        const included = new Set(next.map(row => String(row.id)))
        for (const row of next) {
          let parent = parents.get(String(row.id))
          while (parent && !included.has(parent)) { included.add(parent); parent = parents.get(parent) }
        }
        return rows.filter(row => included.has(String(row.id)))
      }
      return next.filter(row => {
        let parent = parents.get(String(row.id))
        const seen = new Set<string>()
        while (parent && !seen.has(parent)) {
          if (collapsed.has(parent)) return false
          seen.add(parent); parent = parents.get(parent)
        }
        return true
      })
    }
    if (sortCol) {
      next = next.toSorted((a, b) => {
        const av = a[sortCol] == null ? '' : String(a[sortCol])
        const bv = b[sortCol] == null ? '' : String(b[sortCol])
        const an = Number(av)
        const bn = Number(bv)
        if (!Number.isNaN(an) && !Number.isNaN(bn) && av !== '' && bv !== '' && av !== '—' && bv !== '—') {
          return sortAsc ? an - bn : bn - an
        }
        return sortAsc ? av.localeCompare(bv) : bv.localeCompare(av)
      })
    }
    return next
  }, [rows, visibleColumns, search, searchCol, sortCol, sortAsc, tree, parents, collapsed])

  const guides = useMemo(() => tree ? buildTopologyConnectors(filtered.map(row => ({ ...row, topology_id: row.id, topology_parent_id: row.parent_id, topology_depth: row.depth }))) : new Map(), [tree, filtered])

  function onSort(key: string) {
    if (sortCol === key) setSortAsc(!sortAsc)
    else {
      setSortCol(key)
      setSortAsc(true)
    }
  }

  function clearFilters() {
    setSearch('')
    setSearchCol('__all__')
    setSortCol(null)
    setSortAsc(true)
  }

  function toggleColumn(key: string, checked: boolean) {
    const nextKeys = columns
      .filter((col, index) => index === 0 || (col.key === key ? checked : visibleColumns.some((c) => c.key === col.key)))
      .map((col) => col.key)
    setVisibleColKeys(nextKeys)
    if (!checked && searchCol === key) {
      setSearchCol('__all__')
    }
  }

  const tableColumns: DataTableColumn<SdwanTableRow>[] = useMemo(
    () =>
      visibleColumns.map((col) => ({
        key: col.key,
        label: col.label,
        headerTitle: col.label,
        widthPx: Math.max(col.key === 'gateway' ? 136 : col.key === 'gateway6' ? 180 : col.key === 'vpn_underlay' ? 130 : col.key === 'port' || col.key === 'source_port' ? 105 : 0, estimateColumnWidthPx(col.key, filtered, {
          label: col.label,
          flatStatus: true,
          getValue: (row) => row[col.key],
        })),
        widthKind: columnWidth(col.key),
        mono: isMonoColumn(col.key) || col.key === 'gateway' || col.key === 'seq' || col.key === 'id',
        sortable: !tree,
        customIdentityCell: tree && col.key === 'name',
        cellText: (row) => String(row[col.key] ?? '—'),
        isMuted: (row) => row[col.key] == null || row[col.key] === '' || row[col.key] === '—',
        renderCell: (row, _idx, text) => {
          if (tree && col.key === 'name') {
            const id = String(row.id)
            const issueText = hasTopologyIssue(row)
              ? (['Unresolved', 'Ambiguous'].includes(String(row.resolution)) ? String(row.resolution) : 'Issue')
              : undefined
            const issueTitle = Array.isArray(row.issues) && row.issues.length ? row.issues.join('; ') : issueText
            return renderTopologyIdentity({
              identity: id, depth: Math.max(0, Number(row.depth) || 0), childCount: Number(row.child_count ?? 0),
              guide: guides.get(id), label: text, text, collapsed: !search.trim() && collapsed.has(id),
              onToggle: () => {
                if (search.trim()) return
                setCollapsed(old => { const next = new Set(old); if (next.has(id)) next.delete(id); else next.add(id); return next })
              },
              onSelect: () => setSelectedRow(row),
              issue: issueText && <span className="interface-issue-text" title={issueTitle}>{issueText}</span>,
            })
          }
          const tone = inventoryCellTone(col.key, row[col.key], 'sdwan')
          const shown = inventoryDisplayText(col.key, row[col.key], 'sdwan', text)
          return tone ? <span className={`inventory-tone-${tone}`}>{shown}</span> : shown
        },
      })),
    [visibleColumns, filtered, tree, guides, collapsed, search],
  )

  return (
    <section className="sdwan-section">
      <FilterToolbar
        className="report-toolbar"
        query={search}
        onQueryChange={value => { setSearch(value); setSelectedRow(null) }}
        placeholder="Filter rows…"
        searchLabel={`Filter ${title}`}
        filters={<>{viewControls}<ToolbarDisclosure label={searchCol === '__all__' ? 'Filters' : 'Filters (1)'}>
          {scopeControls}
          <label>Search column

          <select
            aria-label={`Search column for ${title}`}
            className="fw-table-col-select"
            value={searchCol}
            onChange={(event) => setSearchCol(event.target.value)}
          >
            <option value="__all__">All columns</option>
            {visibleColumns.map((col) => (
              <option key={col.key} value={col.key}>{col.label}</option>
            ))}
          </select></label>
          <button
            type="button"
            className="filter-clear"
            disabled={!search && !sortCol && searchCol === '__all__'}
            onClick={() => { clearFilters(); setSelectedRow(null) }}
          >
            Clear filters
          </button>
        </ToolbarDisclosure>{tree && <span className="sdwan-tree-legend" aria-label="Topology legend"><span className="sdwan-legend-zone">Zone</span><span className="sdwan-legend-member">Member</span><span className="sdwan-legend-issue">Issue</span></span>}</>}
        actions={<>
          {onOpenRouteLookup && <button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button>}
          {selectedRow && selectionActions?.(selectedRow)}
          {tree && onNavigateObject && target?.id && target.section && <button type="button" className="secondary-button button-compact" disabled={!target?.id || !target.section} onClick={() => { if (target?.id && target.section) onNavigateObject(target.id, target.section) }}>Open configuration</button>}
          <ToolbarDisclosure label={`Columns (${visibleColumns.length})`} align="end">
              {columns.map((col, index) => (
                <label key={col.key}>
                  <input
                    type="checkbox"
                    checked={visibleColumns.some((c) => c.key === col.key)}
                    disabled={index === 0}
                    onChange={(event) => toggleColumn(col.key, event.target.checked)}
                  />
                  {col.label}
                </label>
              ))}
              <button
                className="filter-clear"
                type="button"
                onClick={() => {
                  setVisibleColKeys(undefined)
                }}
              >
                Reset columns
              </button>
          </ToolbarDisclosure>
          <button
            type="button"
            className="secondary-button button-compact fw-csv-btn"
            onClick={() => { const included = new Set(filtered.map(row => row.id)); downloadCsvRows(tree ? [...new Set([...visibleColumns.map(c => c.key), 'id', 'parent_id', 'depth'])] : visibleColumns.map(c => c.key), tree ? rows.filter(row => !search.trim() || included.has(row.id)) : filtered, csvFilename) }}
            title="Export filtered rows to CSV"
          >
            CSV
          </button>
        </>}
      />
      <DataTable
        layout="fill"
        rows={filtered}
        totalCount={rows.length}
        columns={tableColumns}
        rowKey={(row, idx) => tree ? String(row.id) : `${row.id ?? row.seq ?? row.name ?? idx}-${idx}`}
        rowClassName={tree ? row => hasTopologyIssue(row) ? 'row-interface-issue' : row.kind === 'Zone' ? 'row-interface-aggregate' : (row.kind === 'Member' || row.relationship === 'Member') ? 'row-interface-vlan' : '' : undefined}
        resizable
        selectedRow={selectedRow}
        onRowClick={setSelectedRow}
        sortCol={tree ? null : sortCol}
        sortAsc={sortAsc}
        onSort={tree ? undefined : onSort}
        emptyMessage={rows.length ? 'No rows match the current filters.' : emptyText}
        ariaLabel={title}
        wrapClassName="report-table-wrap"
        tableClassName={`report-table fw-table${tree ? " interface-inventory-table" : ""}`}
        resetKey={visibleColKeys}
      />
      {selectedRow && <ReportDetails
        row={selectedRow.detailRow ?? selectedRow}
        subsection={title}
        vendor="fortigate"
        onClose={() => setSelectedRow(null)}
        previous={filtered.indexOf(selectedRow) > 0
          ? () => setSelectedRow(filtered[filtered.indexOf(selectedRow) - 1])
          : undefined}
        next={filtered.indexOf(selectedRow) >= 0 && filtered.indexOf(selectedRow) < filtered.length - 1
          ? () => setSelectedRow(filtered[filtered.indexOf(selectedRow) + 1])
          : undefined}
      />}
    </section>
  )
}
