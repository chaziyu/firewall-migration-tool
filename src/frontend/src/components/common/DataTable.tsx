import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import styles from './DataTable.module.css'

const DEFAULT_ROW_HEIGHT = 30
const DEFAULT_VIRTUAL_OVERSCAN = 8
const DEFAULT_VIRTUAL_THRESHOLD = 50
// Bounds initial mount before clientHeight is measured so large tables never render thousands of DOM rows.
const DEFAULT_VIRTUAL_VIEWPORT_HEIGHT = 600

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
}

function useVirtualRows<T>(rows: T[], rowHeight: number, threshold: number, overscan: number, resetKey: unknown, wrapRows: boolean) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const rafRef = useRef<number | null>(null)
  const [measuredRows, setMeasuredRows] = useState<{ rows: T[]; resetKey: unknown; heights: Map<number, number> }>({ rows, resetKey, heights: new Map() })
  const [scrollState, setScrollState] = useState({ scrollTop: 0, viewportHeight: 0 })

  useEffect(() => {
    const element = wrapRef.current
    if (!element) return
    if (element.scrollTop) element.scrollTop = 0
    const nextHeight = element.clientHeight ?? 0
    setScrollState((current) =>
      current.scrollTop === 0 && current.viewportHeight === nextHeight
        ? current
        : { scrollTop: 0, viewportHeight: nextHeight },
    )
  }, [rows, resetKey])

  useEffect(() => {
    const element = wrapRef.current
    if (!element || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver((entries) => {
      const nextHeight = Math.round(entries[0]?.contentRect.height ?? element.clientHeight)
      setScrollState((current) => current.viewportHeight === nextHeight
        ? current
        : { ...current, viewportHeight: nextHeight })
    })
    observer.observe(element)
    return () => observer.disconnect()
  }, [])

  useEffect(() => () => {
    if (rafRef.current !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafRef.current)
    }
  }, [])

  function onScroll(event: React.UIEvent<HTMLDivElement>) {
    const target = event.currentTarget
    const nextTop = target.scrollTop
    const nextHeight = target.clientHeight
    const apply = () => {
      rafRef.current = null
      setScrollState((current) =>
        current.scrollTop === nextTop && current.viewportHeight === nextHeight
          ? current
          : { scrollTop: nextTop, viewportHeight: nextHeight },
      )
    }
    if (typeof requestAnimationFrame === 'function') {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current)
      rafRef.current = requestAnimationFrame(apply)
    } else {
      apply()
    }
  }

  const rowHeights = measuredRows.rows === rows && Object.is(measuredRows.resetKey, resetKey) ? measuredRows.heights : null
  const offsets = useMemo(() => {
    const result = new Array<number>(rows.length + 1)
    result[0] = 0
    for (let i = 0; i < rows.length; i++) result[i + 1] = result[i] + (wrapRows ? rowHeights?.get(i) ?? rowHeight : rowHeight)
    return result
  }, [rows, rowHeight, wrapRows, rowHeights])
  const virtualize = rows.length > threshold
  const effectiveHeight =
    (scrollState?.viewportHeight ?? 0) > 0 ? scrollState.viewportHeight : DEFAULT_VIRTUAL_VIEWPORT_HEIGHT
  const scrollTop = scrollState?.scrollTop ?? 0
  const findIndexAtOffset = (offset: number) => {
    let low = 0
    let high = rows.length
    while (low < high) {
      const mid = (low + high) >>> 1
      if (offsets[mid + 1] <= offset) low = mid + 1
      else high = mid
    }
    return low
  }
  const startIndex = virtualize ? Math.max(0, findIndexAtOffset(scrollTop) - overscan) : 0
  const endIndex = virtualize ? Math.min(rows.length, findIndexAtOffset(scrollTop + effectiveHeight) + overscan + 1) : rows.length
  function measureRow(index: number, element: HTMLTableRowElement | null) {
    if (!wrapRows || !element) return
    const height = Math.ceil(element.getBoundingClientRect().height)
    if (!height) return
    setMeasuredRows((current) => {
      const currentHeights = current.rows === rows && Object.is(current.resetKey, resetKey) ? current.heights : new Map<number, number>()
      if (currentHeights.get(index) === height) return current
      const heights = new Map(currentHeights)
      heights.set(index, height)
      return { rows, resetKey, heights }
    })
  }

  return {
    wrapRef,
    onScroll,
    virtualize,
    startIndex,
    visibleRows: virtualize ? rows.slice(startIndex, endIndex) : rows,
    measureRow,
    topSpacerHeight: offsets[startIndex],
    bottomSpacerHeight: offsets[rows.length] - offsets[endIndex],
  }
}

export function DataTable<T>({
  rows,
  columns,
  rowKey,
  rowHeight = DEFAULT_ROW_HEIGHT,
  virtualThreshold = DEFAULT_VIRTUAL_THRESHOLD,
  virtualOverscan = DEFAULT_VIRTUAL_OVERSCAN,
  wrapRows = false,
  resizable = false,
  selectedRow = null,
  onRowClick,
  rowClassName,
  sortCol = null,
  sortAsc = true,
  onSort,
  emptyMessage = 'No matching rows.',
  ariaLabel = 'Data table',
  wrapClassName = '',
  tableClassName = '',
  resetKey,
}: {
  rows: T[]
  columns: DataTableColumn<T>[]
  rowKey: (row: T, index: number) => string | number
  rowHeight?: number
  virtualThreshold?: number
  virtualOverscan?: number
  wrapRows?: boolean
  resizable?: boolean
  selectedRow?: T | null
  onRowClick?: (row: T, index: number) => void
  rowClassName?: (row: T, index: number) => string
  sortCol?: string | null
  sortAsc?: boolean
  onSort?: (col: string) => void
  emptyMessage?: string
  ariaLabel?: string
  wrapClassName?: string
  tableClassName?: string
  resetKey?: unknown
}) {
  const { wrapRef, onScroll, startIndex, visibleRows, measureRow, topSpacerHeight, bottomSpacerHeight } = useVirtualRows(
    rows,
    rowHeight,
    virtualThreshold,
    virtualOverscan,
    resetKey,
    wrapRows,
  )
  const [rawOverrides, setWidthOverrides] = useState<Record<string, number>>({})
  const widthOverrides = rawOverrides ?? {}
  const dragCleanupRef = useRef<(() => void) | null>(null)

  useEffect(() => () => {
    dragCleanupRef.current?.()
    dragCleanupRef.current = null
  }, [])

  if (!rows.length) {
    return <p className={`report-empty ${styles.empty}`}>{emptyMessage}</p>
  }

  const effectiveWidths = columns.map((col) => widthOverrides[col.key] ?? col.widthPx)
  const allHaveWidths = effectiveWidths.every((width) => typeof width === 'number')
  const baseTotalWidth = allHaveWidths
    ? effectiveWidths.reduce<number>((sum, width) => sum + (width ?? 0), 0)
    : null
  const hasManualResize = Object.keys(widthOverrides).length > 0

  const tableStyle: React.CSSProperties = allHaveWidths && baseTotalWidth !== null
    ? hasManualResize
      ? { width: `${baseTotalWidth}px`, minWidth: '100%' }
      : { width: '100%', minWidth: `${baseTotalWidth}px` }
    : { width: '100%' }

  const colWidths = effectiveWidths.map((width) => {
    if (typeof width !== 'number') return undefined
    if (allHaveWidths && baseTotalWidth && !hasManualResize) {
      return `${((width / baseTotalWidth) * 100).toFixed(4)}%`
    }
    return `${width}px`
  })

  function startResize(event: React.PointerEvent<HTMLButtonElement>, col: DataTableColumn<T>, currentWidth?: number) {
    if (event.button !== 0) return
    event.preventDefault()
    event.stopPropagation()
    dragCleanupRef.current?.()
    const th = event.currentTarget.closest('th')
    const startWidth = currentWidth ?? th?.getBoundingClientRect().width ?? 120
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
    <div
      ref={wrapRef}
      className={[styles.wrap, wrapClassName].filter(Boolean).join(' ')}
      role="region"
      aria-label={ariaLabel}
      tabIndex={0}
      onScroll={onScroll}
    >
      <table
        className={[styles.table, tableClassName].filter(Boolean).join(' ')}
        style={tableStyle}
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
          {topSpacerHeight > 0 && (
            <tr aria-hidden="true" className={`report-virtual-spacer ${styles.spacer}`}>
              <td colSpan={columns.length} style={{ height: `${topSpacerHeight}px` }} />
            </tr>
          )}
          {visibleRows.map((row, offset) => {
            const rowIndex = startIndex + offset
            const extraRowClass = rowClassName?.(row, rowIndex) ?? ''
            const trClasses = [
              !wrapRows ? styles.singleLineRow : '',
              onRowClick ? styles.clickableRow : '',
              selectedRow === row ? `selected ${styles.selected ?? ''}` : '',
              extraRowClass,
            ].filter(Boolean).join(' ')

            return (
              <tr
                key={rowKey(row, rowIndex)}
                ref={(element) => measureRow(rowIndex, element)}
                aria-rowindex={rowIndex + 2}
                className={trClasses || undefined}
                onClick={onRowClick ? () => onRowClick(row, rowIndex) : undefined}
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
                    wrapRows ? styles.wrapCell : styles.singleLineCell,
                    muted ? `report-not-reported ${styles.mutedValue}` : '',
                    col.mono ? `${styles.mono} fw-cell-mono` : '',
                  ].filter(Boolean).join(' ')
                  const tdClasses = [
                    col.widthKind ? `report-column-${col.widthKind}` : '',
                    colIndex === 0 ? 'report-identity' : '',
                  ].filter(Boolean).join(' ')

                  if (colIndex === 0 && onRowClick && col.customIdentityCell) {
                    return <td key={col.key} className={tdClasses || undefined}><span className={cellClasses} title={title}>{content}</span></td>
                  }
                  if (colIndex === 0 && onRowClick) {
                    return (
                      <td key={col.key} className={tdClasses || undefined}>
                        <button
                          type="button"
                          className={[styles.identityBtn, col.mono ? styles.mono : '', muted ? styles.mutedValue : ''].filter(Boolean).join(' ')}
                          title={title}
                          onClick={(event) => {
                            event?.stopPropagation?.()
                            onRowClick(row, rowIndex)
                          }}
                        >
                          {content}
                        </button>
                      </td>
                    )
                  }

                  return (
                    <td key={col.key} className={tdClasses || undefined}>
                      <span className={cellClasses} title={title}>
                        {content}
                      </span>
                    </td>
                  )
                })}
              </tr>
            )
          })}
          {bottomSpacerHeight > 0 && (
            <tr aria-hidden="true" className={`report-virtual-spacer ${styles.spacer}`}>
              <td colSpan={columns.length} style={{ height: `${bottomSpacerHeight}px` }} />
            </tr>
          )}
        </tbody>
      </table>
    </div>
  )
}
