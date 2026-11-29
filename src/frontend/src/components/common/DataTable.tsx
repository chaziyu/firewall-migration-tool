import { useEffect, useRef, useState, type ReactNode } from 'react'
import styles from './DataTable.module.css'

const DEFAULT_ROW_HEIGHT = 38
const DEFAULT_VIRTUAL_OVERSCAN = 8
const DEFAULT_VIRTUAL_THRESHOLD = 50
// Bounds initial mount before clientHeight is measured so large tables never render thousands of DOM rows.
const DEFAULT_VIRTUAL_VIEWPORT_HEIGHT = 600

export type DataTableColumn<T> = {
  key: string
  label: string
  widthPx?: number
  widthKind?: 'short' | 'identity' | 'content'
  mono?: boolean
  sortable?: boolean
  cellText?: (row: T) => string
  cellTitle?: (row: T, text: string) => string | undefined
  isMuted?: (row: T) => boolean
  renderCell?: (row: T, index: number, text: string) => ReactNode
}

function useVirtualRows<T>(rows: T[], rowHeight: number, threshold: number, overscan: number, resetKey: unknown) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const rafRef = useRef<number | null>(null)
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

  const virtualize = rows.length > threshold
  const effectiveHeight =
    (scrollState?.viewportHeight ?? 0) > 0 ? scrollState.viewportHeight : DEFAULT_VIRTUAL_VIEWPORT_HEIGHT
  const scrollTop = scrollState?.scrollTop ?? 0
  const startIndex = virtualize ? Math.max(0, Math.floor(scrollTop / rowHeight) - overscan) : 0
  const endIndex = virtualize
    ? Math.min(rows.length, Math.ceil((scrollTop + effectiveHeight) / rowHeight) + overscan)
    : rows.length

  return {
    wrapRef,
    onScroll,
    startIndex,
    visibleRows: virtualize ? rows.slice(startIndex, endIndex) : rows,
    topSpacerHeight: startIndex * rowHeight,
    bottomSpacerHeight: (rows.length - endIndex) * rowHeight,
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
  const { wrapRef, onScroll, startIndex, visibleRows, topSpacerHeight, bottomSpacerHeight } = useVirtualRows(
    rows,
    rowHeight,
    virtualThreshold,
    virtualOverscan,
    resetKey,
  )

  if (!rows.length) {
    return <p className={`report-empty ${styles.empty}`}>{emptyMessage}</p>
  }

  const totalWidth = columns.every((col) => typeof col.widthPx === 'number')
    ? columns.reduce((sum, col) => sum + (col.widthPx ?? 0), 0)
    : null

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
        style={totalWidth ? { width: `${totalWidth}px` } : undefined}
      >
        <colgroup>
          {columns.map((col) => (
            <col key={col.key} style={col.widthPx ? { width: `${col.widthPx}px` } : undefined} />
          ))}
        </colgroup>
        <thead>
          <tr>
            {columns.map((col, index) => {
              const sortable = Boolean(onSort && col.sortable !== false)
              const isSorted = sortCol === col.key
              const thClasses = [
                col.widthKind ? `report-column-${col.widthKind}` : '',
                index === 0 ? 'report-identity' : '',
                sortable ? `${styles.sortableTh} fw-sortable-th` : '',
              ].filter(Boolean).join(' ')
              return (
                <th
                  key={col.key}
                  scope="col"
                  className={thClasses || undefined}
                  onClick={sortable ? () => onSort?.(col.key) : undefined}
                  title={sortable ? `Sort by ${col.label}` : col.label}
                >
                  {col.label}
                  {isSorted ? (sortAsc ? ' ▲' : ' ▼') : ''}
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
                className={trClasses || undefined}
                onClick={onRowClick ? () => onRowClick(row, rowIndex) : undefined}
              >
                {columns.map((col, colIndex) => {
                  const rawText = col.cellText ? col.cellText(row) : '—'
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
