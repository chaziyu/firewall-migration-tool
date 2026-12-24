import { useDeferredValue, useMemo, useState, type ComponentProps, type ReactNode } from 'react'
import { DataTable, type DataTableColumn } from '../common/DataTable'
import { FilterToolbar } from './FilterToolbar'
import { MetricGrid, type MetricItem } from './MetricGrid'
import styles from './ExplorerTemplate.module.css'

export type ExplorerDataTableProps<T> = Omit<
  ComponentProps<typeof DataTable<T>>,
  'rows' | 'columns' | 'rowKey' | 'selectedRow' | 'onRowClick' | 'emptyMessage'
>

export type ExplorerTemplateProps<T> = {
  title?: string
  description?: string
  metrics?: MetricItem[]
  rows: T[]
  columns: DataTableColumn<T>[]
  rowKey?: (row: T, index: number) => string | number
  getSearchText?: (row: T) => string
  searchPlaceholder?: string
  filters?: ReactNode
  actions?: ReactNode
  selectedRow?: T | null
  onSelectRow?: (row: T | null) => void
  renderDetail?: (row: T, close: () => void) => ReactNode
  emptyMessage?: string
  tableProps?: Partial<ExplorerDataTableProps<T>>
  className?: string
}

function defaultSearchText<T>(row: T, columns: DataTableColumn<T>[]): string {
  if (!row || typeof row !== 'object') return String(row ?? '')
  const record = row as Record<string, unknown>
  return columns
    .map((col) => (col.cellText ? col.cellText(row) : record[col.key] ?? ''))
    .join(' ')
}

export function ExplorerTemplate<T>({
  title,
  description,
  metrics,
  rows,
  columns,
  rowKey,
  getSearchText,
  searchPlaceholder = 'Filter rows…',
  filters,
  actions,
  selectedRow = null,
  onSelectRow,
  renderDetail,
  emptyMessage = 'No matching rows.',
  tableProps,
  className = '',
}: ExplorerTemplateProps<T>) {
  const [query, setQuery] = useState('')
  const deferredQuery = useDeferredValue(query)

  const indexedRows = useMemo(
    () =>
      rows.map((row) => ({
        row,
        search: (getSearchText ? getSearchText(row) : defaultSearchText(row, columns)).toLowerCase(),
      })),
    [rows, columns, getSearchText],
  )

  const filteredRows = useMemo(() => {
    const needle = deferredQuery.trim().toLowerCase()
    if (!needle) return rows
    return indexedRows.filter((entry) => entry.search.includes(needle)).map((entry) => entry.row)
  }, [rows, indexedRows, deferredQuery])

  const hasDetail = Boolean(selectedRow && renderDetail)
  const resolvedRowKey = rowKey ?? ((_: T, index: number) => index)

  return (
    <section className={[styles.explorer, className].filter(Boolean).join(' ')}>
      {(title || description) && (
        <header className={styles.header}>
          {title && <h2 className={styles.title}>{title}</h2>}
          {description && <p className={styles.description}>{description}</p>}
        </header>
      )}

      {metrics && metrics.length > 0 && <MetricGrid items={metrics} />}

      <FilterToolbar
        query={query}
        onQueryChange={setQuery}
        placeholder={searchPlaceholder}
        resultCount={filteredRows.length}
        totalCount={rows.length}
        filters={filters}
        actions={actions}
      />

      <div className={[styles.workspace, hasDetail ? styles.workspaceWithDetail : ''].filter(Boolean).join(' ')}>
        <div className={styles.tablePane}>
          <DataTable
            rows={filteredRows}
            columns={columns}
            rowKey={resolvedRowKey}
            selectedRow={selectedRow}
            onRowClick={onSelectRow ? (row) => onSelectRow(row === selectedRow ? null : row) : undefined}
            emptyMessage={emptyMessage}
            {...tableProps}
          />
        </div>

        {hasDetail && selectedRow && renderDetail && (
          <aside className={styles.detailPane} aria-label="Selected row details">
            {renderDetail(selectedRow, () => onSelectRow?.(null))}
          </aside>
        )}
      </div>
    </section>
  )
}
