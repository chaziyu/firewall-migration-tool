import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import styles from './DataTable.module.css'
import { useVirtualRows } from './useVirtualRows'

// Minimum row height; the virtualizer measures expanded rows.
const ROW_HEIGHT = 35
const DEFAULT_VIRTUAL_OVERSCAN = 8
const DEFAULT_VIRTUAL_THRESHOLD = 50

export type DataTableColumn<T> = {
  key: string
  label: string
  headerTitle?: string
  widthPx?: number
  widthKind?: 'short' | 'identity' | 'content'
  mono?: boolean
  sortable?: boolean
  cellText?: (row: T) => string
  cellTitle?: (row: T, text: string) => string | undefined
  isMuted?: (row: T) => boolean
  renderCell?: (row: T, index: number, text: string) => ReactNode
  customIdentityCell?: boolean
  singleLine?: boolean
}

export function DataTable<T>({
  rows,
  columns,
  rowKey,
  virtualThreshold = DEFAULT_VIRTUAL_THRESHOLD,
  virtualOverscan = DEFAULT_VIRTUAL_OVERSCAN,
  resizable = false,
  selectedRow = null,
  onRowClick,
  onRowDoubleClick,
  rowClassName,
  sortCol = null,
  sortAsc = true,
  onSort,
  emptyMessage = 'No matching rows.',
  ariaLabel = 'Data table',
  wrapClassName = '',
  tableClassName = '',
  resetKey,
  totalCount,
  layout = 'flow',
  flowPageSize = 50,
}: {
  rows: T[]
  columns: DataTableColumn<T>[]
  rowKey: (row: T, index: number) => string | number
  virtualThreshold?: number
  virtualOverscan?: number
  resizable?: boolean
  selectedRow?: T | null
  onRowClick?: (row: T, index: number) => void
  onRowDoubleClick?: (row: T, index: number) => void
  rowClassName?: (row: T, index: number) => string
  sortCol?: string | null
  sortAsc?: boolean
  onSort?: (col: string) => void
  emptyMessage?: string
  ariaLabel?: string
  wrapClassName?: string
  tableClassName?: string
  resetKey?: unknown
  totalCount?: number
  /** A single primary table fills the workspace; supporting tables use document flow. */
  layout?: 'fill' | 'flow'
  flowPageSize?: number
}) {
  const [fallbackFlow, setFallbackFlow] = useState(false)
  const [pageState, setPageState] = useState({ key: resetKey, count: rows.length, page: 0 })
  const flow = layout === 'flow'
  const scrollFallback = layout === 'fill' && fallbackFlow
  const pageSize = Math.max(1, Math.floor(flowPageSize))
  const pageCount = Math.max(1, Math.ceil(rows.length / pageSize))
  const currentPage = Object.is(pageState.key, resetKey) && pageState.count === rows.length ? Math.min(pageState.page, pageCount - 1) : 0
  const setPage = (page: number) => setPageState({ key: resetKey, count: rows.length, page })
  const [rawOverrides, setWidthOverrides] = useState<Record<string, number>>({})
  const dragCleanupRef = useRef<(() => void) | null>(null)

  useEffect(() => () => {
    dragCleanupRef.current?.()
    dragCleanupRef.current = null
  }, [])

  const { effectiveWidths, tableStyle, colWidths } = useMemo(() => {
    const widthOverrides = rawOverrides ?? {}
    const widths = columns.map((col) => widthOverrides[col.key] ?? col.widthPx)
    const allHaveWidths = widths.every((width) => typeof width === 'number')
    const baseTotalWidth = allHaveWidths
      ? widths.reduce<number>((sum, width) => sum + (width ?? 0), 0)
      : null
    const hasManualResize = Object.keys(widthOverrides).length > 0

    const style: React.CSSProperties = allHaveWidths && baseTotalWidth !== null
      ? hasManualResize
        ? { width: `${baseTotalWidth}px`, minWidth: '100%' }
        : { width: '100%', minWidth: `${baseTotalWidth}px` }
      : { width: '100%' }

    const resolvedColWidths = widths.map((width) => {
      if (typeof width !== 'number') return undefined
      if (allHaveWidths && baseTotalWidth && !hasManualResize) {
        return `${((width / baseTotalWidth) * 100).toFixed(4)}%`
      }
      return `${width}px`
    })

    return { effectiveWidths: widths, tableStyle: style, colWidths: resolvedColWidths }
  }, [columns, rawOverrides])

  const { wrapRef, onScroll, virtualize: virtualized, startIndex: virtualStart, visibleRows: virtualRows, topSpacerHeight, bottomSpacerHeight } = useVirtualRows(
    rows,
    ROW_HEIGHT,
    virtualThreshold,
    virtualOverscan,
    resetKey,
    layout === 'fill' ? columns.map((column, index) => column.key + ':' + (colWidths[index] ?? '')).join('|') : undefined,
  )

  const hasRows = rows.length > 0
  useEffect(() => {
    if (layout !== 'fill' || !hasRows || typeof MutationObserver === 'undefined') return
    const main = wrapRef.current?.closest<HTMLElement>('.app-content')
    if (!main) return
    const sync = () => setFallbackFlow(main.dataset.workspaceLayout !== 'fit')
    // The shell may finish allocating space after this effect has mounted.
    const frame = requestAnimationFrame(sync)
    const observer = new MutationObserver(sync)
    observer.observe(main, { attributes: true, attributeFilter: ['data-workspace-layout'] })
    return () => { cancelAnimationFrame(frame); observer.disconnect() }
  }, [layout, hasRows, wrapRef])
  // Primary inventories always use the same virtualized scroll window.
  const virtualize = !flow && virtualized
  const startIndex = flow ? currentPage * pageSize : virtualStart
  const visibleRows = flow ? rows.slice(startIndex, startIndex + pageSize) : virtualRows
  const pager = flow && pageCount > 1 ? (
    <div className={styles.pagination} role="group" aria-label={ariaLabel + ' pages'}>
      <button type="button" className="secondary-button button-compact" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</button>
      <span role="status">{(startIndex + 1).toLocaleString()}–{Math.min(rows.length, startIndex + pageSize).toLocaleString()} of {rows.length.toLocaleString()} rows</span>
      <button type="button" className="secondary-button button-compact" disabled={currentPage + 1 >= pageCount} onClick={() => setPage(currentPage + 1)}>Next</button>
    </div>
  ) : null
  const footer = typeof totalCount === 'number' ? <div className={styles.footer} role="status">{rows.length.toLocaleString()} of {totalCount.toLocaleString()} rows</div> : null
  if (!rows.length) {
    return <><p className={`report-empty ${styles.empty}`}>{emptyMessage}</p>{footer}</>
  }

  function startResize(event: React.PointerEvent<HTMLButtonElement>, col: DataTableColumn<T>, currentWidth?: number) {
    if (event.button !== 0) return
    event.preventDefault()
    event.stopPropagation()
    dragCleanupRef.current?.()
    const th = event.currentTarget.closest('th')
    const startWidth = th?.getBoundingClientRect().width ?? currentWidth ?? 120
    const startX = event.clientX
    const handle = event.currentTarget
    const pointerId = event.pointerId
    try { handle.setPointerCapture(pointerId) } catch { return }
    const root = handle.ownerDocument.documentElement
    root.classList.add(styles.resizing)

    const onPointerMove = (moveEvent: PointerEvent) => {
      if (moveEvent.pointerId !== pointerId) return
      const nextWidth = Math.round(Math.min(600, Math.max(48, startWidth + (moveEvent.clientX - startX))))
      setWidthOverrides((prev) => ({ ...(prev ?? {}), [col.key]: nextWidth }))
    }

    const cleanup = () => {
      root.classList.remove(styles.resizing)
      handle.removeEventListener('pointermove', onPointerMove)
      handle.removeEventListener('pointerup', cleanup)
      handle.removeEventListener('pointercancel', cleanup)
      handle.removeEventListener('lostpointercapture', cleanup)
      try { if (handle.hasPointerCapture(pointerId)) handle.releasePointerCapture(pointerId) } catch { /* Already released. */ }
      if (dragCleanupRef.current === cleanup) {
        dragCleanupRef.current = null
      }
    }

    dragCleanupRef.current = cleanup
    handle.addEventListener('pointermove', onPointerMove)
    handle.addEventListener('pointerup', cleanup)
    handle.addEventListener('pointercancel', cleanup)
    handle.addEventListener('lostpointercapture', cleanup)
  }

  function resetColumnWidth(event: React.MouseEvent<HTMLButtonElement>, key: string) {
    event.preventDefault()
    event.stopPropagation()
    setWidthOverrides((prev) => {
      const current = prev ?? {}
      if (!(key in current)) return current
      const next = { ...current }
      delete next[key]
      return next
    })
  }

  return (
    <>
    <div
      ref={wrapRef}
      data-shared-table="true"
      data-workspace-viewport={layout === 'fill' ? 'fill' : undefined}
      data-table-layout={flow ? 'flow' : scrollFallback ? 'scroll' : 'fill'}
      data-virtualized={virtualize ? "true" : undefined}
      className={[styles.wrap, wrapClassName].filter(Boolean).join(' ')}
      role="region"
      aria-label={ariaLabel}
      tabIndex={0}
      onScroll={flow ? undefined : onScroll}
    >
      <table
        data-shared-table="true"
        className={[styles.table, tableClassName].filter(Boolean).join(' ')}
        style={{ ...tableStyle, '--data-row-height': `${ROW_HEIGHT}px` } as React.CSSProperties}
        aria-rowcount={rows.length + 1}
      >
        <colgroup>
          {columns.map((col, index) => {
            const width = colWidths[index]
            return <col key={col.key} style={width ? { width } : undefined} />
          })}
        </colgroup>
        <thead>
          <tr aria-rowindex={1}>
            {columns.map((col, index) => {
              const sortable = Boolean(onSort && col.sortable !== false)
              const isSorted = sortCol === col.key
              const thClasses = [
                col.widthKind ? `report-column-${col.widthKind}` : '',
                index === 0 ? 'report-identity' : '',
                sortable ? `${styles.sortableTh} fw-sortable-th` : '',
              ].filter(Boolean).join(' ')
              const baseTitle = col.headerTitle ?? col.label
              return (
                <th
                  key={col.key}
                  scope="col"
                  className={thClasses || undefined}
                  aria-sort={isSorted ? (sortAsc ? 'ascending' : 'descending') : undefined}
                  title={baseTitle}
                >
                  {sortable ? (
                    <button type="button" className={styles.sortButton} onClick={() => onSort?.(col.key)} aria-label={`Sort by ${baseTitle}`} aria-description="Sortable">
                      {col.label}{isSorted && <span aria-hidden="true"> {sortAsc ? '▲' : '▼'}</span>}
                    </button>
                  ) : col.label}
                  {resizable && (
                    <button
                      type="button"
                      className={styles.resizeHandle}
                      role="separator"
                      aria-orientation="vertical"
                      aria-label={`Resize ${baseTitle} column`}
                      aria-valuemin={48}
                      aria-valuemax={600}
                      aria-valuenow={Math.round(effectiveWidths[index] ?? 120)}
                      aria-valuetext={`${Math.round(effectiveWidths[index] ?? 120)} pixels`}
                      tabIndex={0}
                      title="Drag or use arrow keys to resize. Double-click to reset."
                      onClick={(event) => event.stopPropagation()}
                      onDoubleClick={(event) => resetColumnWidth(event, col.key)}
                      onPointerDown={(event) => startResize(event, col, effectiveWidths[index])}
                      onKeyDown={(event) => {
                        if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return
                        event.preventDefault()
                        const delta = event.key === 'ArrowRight' ? (event.shiftKey ? 32 : 8) : (event.shiftKey ? -32 : -8)
                        setWidthOverrides((prev) => ({ ...(prev ?? {}), [col.key]: Math.min(600, Math.max(48, Math.round((effectiveWidths[index] ?? 120) + delta))) }))
                      }}
                    />
                  )}
                </th>
              )
            })}
          </tr>
        </thead>
        <tbody>
          {virtualize && topSpacerHeight > 0 && (
            <tr key="virtual-spacer-top" aria-hidden="true" className={`report-virtual-spacer ${styles.spacer}`}>
              <td colSpan={columns.length} style={{ height: `${topSpacerHeight}px` }} />
            </tr>
          )}
          {visibleRows.map((row, offset) => {
            const rowIndex = startIndex + offset
            const extraRowClass = rowClassName?.(row, rowIndex) ?? ''
            const trClasses = [
              onRowClick ? styles.clickableRow : '',
              selectedRow === row ? `selected ${styles.selected ?? ''}` : '',
              extraRowClass,
            ].filter(Boolean).join(' ')

            return (
              <tr
                key={rowKey(row, rowIndex)}
                aria-rowindex={rowIndex + 2}
                data-virtual-row={virtualize ? rowIndex : undefined}
                className={trClasses || undefined}
                onClick={onRowClick ? () => onRowClick(row, rowIndex) : undefined}
                onDoubleClick={onRowDoubleClick ? (event) => {
                  if ((event.target as HTMLElement).closest('[role="separator"]')) return
                  onRowDoubleClick(row, rowIndex)
                } : undefined}
              >
                {columns.map((col, colIndex) => {
                  const fallbackValue =
                    row && typeof row === 'object' ? (row as Record<string, unknown>)[col.key] : undefined
                  const rawText = col.cellText
                    ? col.cellText(row)
                    : fallbackValue == null || fallbackValue === ''
                      ? '—'
                      : String(fallbackValue)
                  const title = col.cellTitle ? col.cellTitle(row, rawText) : rawText
                  const muted = col.isMuted?.(row) ?? false
                  const content = col.renderCell ? col.renderCell(row, rowIndex, rawText) : rawText
                  const cellClasses = [
                    'report-cell',
                    styles.wrapCell,
                    col.singleLine ? styles.singleLine : '',
                    muted ? `report-not-reported ${styles.mutedValue}` : '',
                    col.mono ? `${styles.mono} fw-cell-mono` : '',
                  ].filter(Boolean).join(' ')
                  const tdClasses = [
                    col.widthKind ? `report-column-${col.widthKind}` : '',
                    colIndex === 0 ? 'report-identity' : '',
                  ].filter(Boolean).join(' ')

                  if (colIndex === 0 && onRowClick && col.customIdentityCell) {
                    return <td key={col.key} className={tdClasses || undefined}><div className={styles.cellFrame} data-cell-frame="true"><div className={cellClasses} data-limited-wrap="true" title={title}>{content}</div></div></td>
                  }
                  if (colIndex === 0 && onRowClick) {
                    return (
                      <td key={col.key} className={tdClasses || undefined}>
                        <div className={styles.cellFrame} data-cell-frame="true">
                        <button
                          type="button"
                          className={[styles.identityBtn, styles.wrapCell, col.singleLine ? styles.singleLine : '', col.mono ? styles.mono : '', muted ? styles.mutedValue : ''].filter(Boolean).join(' ')}
                          data-limited-wrap="true"
                          title={title}
                          onClick={(event) => {
                            event?.stopPropagation?.()
                            onRowClick(row, rowIndex)
                          }}
                        >
                          {content}
                        </button>
                        </div>
                      </td>
                    )
                  }

                  return (
                    <td key={col.key} className={tdClasses || undefined}>
                      <div className={styles.cellFrame} data-cell-frame="true">
                        <div className={cellClasses} data-limited-wrap="true" title={title}>
                          {content}
                        </div>
                      </div>
                    </td>
                  )
                })}
              </tr>
            )
          })}
          {virtualize && bottomSpacerHeight > 0 && (
            <tr key="virtual-spacer-bottom" aria-hidden="true" className={`report-virtual-spacer ${styles.spacer}`}>
              <td colSpan={columns.length} style={{ height: `${bottomSpacerHeight}px` }} />
            </tr>
          )}
        </tbody>
      </table>
    </div>
    {pager}
    {footer}
    </>
  )
}
