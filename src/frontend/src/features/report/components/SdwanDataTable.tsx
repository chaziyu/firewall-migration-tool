import { useMemo, useState } from 'react'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { downloadCsvRows, estimateColumnWidthPx } from '../presentation/columns'
import { cellBadgeVariant, columnWidth, isMonoColumn } from '../reportFormatting'
import { ReportDetails } from '../ReportDetails'
import type { SdwanColumn, SdwanTableRow } from '../presentation/sdwan'

export function SdwanDataTable({
  title,
  columns,
  rows,
  emptyText,
  csvFilename,
  highlightDisabled = false,
  legend,
}: {
  title: string
  columns: SdwanColumn[]
  rows: SdwanTableRow[]
  emptyText: string
  csvFilename: string
  highlightDisabled?: boolean
  legend?: Array<{ label: string; variant: 'default' | 'danger' }>
}) {
  const [search, setSearch] = useState('')
  const [searchCol, setSearchCol] = useState('__all__')
  const [sortCol, setSortCol] = useState<string | null>(null)
  const [sortAsc, setSortAsc] = useState(true)
  const [wrapRows, setWrapRows] = useState(true)
  const [visibleColKeys, setVisibleColKeys] = useState<string[] | undefined>(undefined)
  const [selectedRow, setSelectedRow] = useState<SdwanTableRow | null>(null)

  const visibleColumns = useMemo(() => {
    if (!visibleColKeys) return columns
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
  }, [rows, visibleColumns, search, searchCol, sortCol, sortAsc])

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
        widthPx: estimateColumnWidthPx(col.key, filtered, {
          label: col.label,
          getValue: (row) => row[col.key],
        }),
        widthKind: columnWidth(col.key),
        mono: isMonoColumn(col.key) || col.key === 'gateway' || col.key === 'seq' || col.key === 'id',
        sortable: true,
        cellText: (row) => String(row[col.key] ?? '—'),
        isMuted: (row) => row[col.key] == null || row[col.key] === '' || row[col.key] === '—',
        renderCell: (row, _idx, text) => {
          const badge = col.key === 'status' ? cellBadgeVariant('status', row[col.key]) : null
          return badge ? <span className={`fw-badge fw-badge-${badge}`}>{text}</span> : text
        },
      })),
    [visibleColumns, filtered],
  )

  return (
    <section className="sdwan-section">
      <h3 className="sdwan-section-title">
        <span className="sdwan-section-dot" aria-hidden="true" />
        {title}
      </h3>
      {legend && rows.length > 0 && (
        <div className="fw-legend" aria-label={`${title} legend`}>
          {legend.map((item) => (
            <span key={item.label} className={`fw-legend-item fw-legend-${item.variant}`}>
              <span className="fw-legend-swatch" aria-hidden="true" />
              {item.label}
            </span>
          ))}
        </div>
      )}
      <div className="report-toolbar fw-table-toolbar">
        <label className="report-search-control">
          <span className="visually-hidden">Filter {title}</span>
          <input
            type="search"
            value={search}
            placeholder="Filter rows..."
            aria-label={`Filter ${title}`}
            onChange={(event) => { setSearch(event.target.value); setSelectedRow(null) }}
          />
        </label>
        <div className="report-filter-controls">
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
          </select>
          <button
            type="button"
            className="filter-clear"
            disabled={!search && !sortCol && searchCol === '__all__'}
            onClick={() => { clearFilters(); setSelectedRow(null) }}
          >
            Clear filters
          </button>
        </div>
        <div className="fw-table-toolbar-right">
          <button
            type="button"
            className={`secondary-button button-compact fw-wrap-toggle${wrapRows ? ' active' : ''}`}
            aria-pressed={wrapRows}
            onClick={() => setWrapRows((current) => !current)}
            title="Toggle multi-line wrapping for long cell values"
          >
            Wrap
          </button>
          <button
            type="button"
            className="secondary-button button-compact fw-csv-btn"
            onClick={() => downloadCsvRows(visibleColumns.map((c) => c.key), filtered, csvFilename)}
            title="Export filtered rows to CSV"
          >
            ⬇ CSV
          </button>
          <details className="report-column-selector">
            <summary>Columns ({visibleColumns.length})</summary>
            <div>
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
            </div>
          </details>
        </div>
      </div>
      <DataTable
        rows={filtered}
        columns={tableColumns}
        rowKey={(row, idx) => `${row.id ?? row.seq ?? row.name ?? idx}-${idx}`}
        rowHeight={wrapRows ? 64 : 38}
        wrapRows={wrapRows}
        resizable
        selectedRow={selectedRow}
        onRowClick={setSelectedRow}
        rowClassName={(row) => (highlightDisabled && String(row.status ?? '').toLowerCase() === 'disable' ? 'row-danger' : '')}
        sortCol={sortCol}
        sortAsc={sortAsc}
        onSort={onSort}
        emptyMessage={rows.length ? 'No rows match the current filters.' : emptyText}
        ariaLabel={title}
        wrapClassName="report-table-wrap"
        tableClassName="report-table fw-table"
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
