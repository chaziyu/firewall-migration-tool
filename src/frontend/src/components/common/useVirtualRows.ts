import { useEffect, useMemo, useRef, useState } from 'react'

// Bounds initial mount before clientHeight is measured so large tables never render thousands of DOM rows.
const DEFAULT_VIRTUAL_VIEWPORT_HEIGHT = 600

export function useVirtualRows<T>(
  rows: T[],
  rowHeight: number,
  threshold: number,
  overscan: number,
  resetKey: unknown,
  wrapRows: boolean,
  widthKey = '',
) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const rafRef = useRef<number | null>(null)
  const measureFrame = useRef<number | null>(null)
  const pending = useRef<{ rows: T[]; key: unknown; widthKey: string; width: number; elements: Map<number, HTMLTableRowElement> } | null>(null)
  const [measuredRows, setMeasuredRows] = useState<{ rows: T[]; resetKey: unknown; widthKey: string; width: number; heights: Map<number, number> }>({
    rows,
    resetKey,
    widthKey,
    width: 0,
    heights: new Map(),
  })
  const [scrollState, setScrollState] = useState({ scrollTop: 0, viewportHeight: 0, viewportWidth: 0 })

  useEffect(() => {
    const element = wrapRef.current
    if (!element) return
    if (element.scrollTop) element.scrollTop = 0
    const nextHeight = element.clientHeight ?? 0
    setScrollState((current) =>
      current.scrollTop === 0 && current.viewportHeight === nextHeight && current.viewportWidth === element.clientWidth
        ? current
        : { scrollTop: 0, viewportHeight: nextHeight, viewportWidth: element.clientWidth },
    )
  }, [rows, resetKey])

  const hasRows = rows.length > 0
  useEffect(() => {
    const element = wrapRef.current
    if (!element || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver((entries) => {
      const nextHeight = Math.round(entries[0]?.contentRect.height ?? element.clientHeight)
      const nextWidth = element.clientWidth
      setScrollState((current) => (current.viewportHeight === nextHeight && current.viewportWidth === nextWidth
        ? current
        : { ...current, viewportHeight: nextHeight, viewportWidth: nextWidth }))
    })
    observer.observe(element)
    return () => observer.disconnect()
  }, [hasRows])

  useEffect(() => () => {
    if (rafRef.current !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafRef.current)
    }
    if (measureFrame.current !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(measureFrame.current)
    measureFrame.current = null
    pending.current = null
  }, [])

  function onScroll(event: React.UIEvent<HTMLDivElement>) {
    const target = event.currentTarget
    const nextTop = target.scrollTop
    const nextHeight = target.clientHeight
    const nextWidth = target.clientWidth
    const apply = () => {
      rafRef.current = null
      setScrollState((current) =>
        current.scrollTop === nextTop && current.viewportHeight === nextHeight && current.viewportWidth === nextWidth
          ? current
          : { scrollTop: nextTop, viewportHeight: nextHeight, viewportWidth: nextWidth },
      )
    }
    if (typeof requestAnimationFrame === 'function') {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current)
      rafRef.current = requestAnimationFrame(apply)
    } else {
      apply()
    }
  }

  const width = scrollState.viewportWidth
  const rowHeights = measuredRows.rows === rows && Object.is(measuredRows.resetKey, resetKey) && measuredRows.widthKey === widthKey && measuredRows.width === width ? measuredRows.heights : null
  const offsets = useMemo(() => {
    if (!wrapRows || rows.length <= threshold) return null
    const result = new Array<number>(rows.length + 1)
    result[0] = 0
    for (let i = 0; i < rows.length; i++) result[i + 1] = result[i] + (rowHeights?.get(i) ?? rowHeight)
    return result
  }, [rows, rowHeight, wrapRows, rowHeights, threshold])
  const virtualize = rows.length > threshold
  const effectiveHeight =
    (scrollState?.viewportHeight ?? 0) > 0 ? scrollState.viewportHeight : DEFAULT_VIRTUAL_VIEWPORT_HEIGHT
  const scrollTop = scrollState?.scrollTop ?? 0
  const offsetAt = (index: number) => offsets?.[index] ?? index * rowHeight
  const findIndexAtOffset = (offset: number) => {
    if (!offsets) return Math.min(rows.length, Math.max(0, Math.floor(offset / rowHeight)))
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
    if (!wrapRows || !virtualize) return
    if (!element) {
      pending.current?.elements.delete(index)
      return
    }
    const batch = pending.current
    if (!batch || batch.rows !== rows || !Object.is(batch.key, resetKey) || batch.widthKey !== widthKey || batch.width !== width) {
      pending.current = { rows, key: resetKey, widthKey, width, elements: new Map() }
    }
    pending.current!.elements.set(index, element)
    if (measureFrame.current !== null) return

    const flush = () => {
      measureFrame.current = null
      const currentBatch = pending.current
      pending.current = null
      if (!currentBatch) return
      const measured = new Map<number, number>()
      for (const [rowIndex, rowElement] of currentBatch.elements) {
        if (!rowElement.isConnected) continue
        const height = Math.ceil(rowElement.getBoundingClientRect().height)
        if (height > 0) measured.set(rowIndex, height)
      }
      if (!measured.size) return
      setMeasuredRows(current => {
        const same = current.rows === currentBatch.rows && Object.is(current.resetKey, currentBatch.key) && current.widthKey === currentBatch.widthKey && current.width === currentBatch.width
        const previous = same ? current.heights : new Map<number, number>()
        if (same && [...measured].every(([i, h]) => previous.get(i) === h)) return current
        const heights = new Map(previous)
        for (const [i, h] of measured) heights.set(i, h)
        return { rows: currentBatch.rows, resetKey: currentBatch.key, widthKey: currentBatch.widthKey, width: currentBatch.width, heights }
      })
    }
    if (typeof requestAnimationFrame === 'function') measureFrame.current = requestAnimationFrame(flush)
    else flush()
  }

  return {
    wrapRef,
    onScroll,
    virtualize,
    startIndex,
    visibleRows: virtualize ? rows.slice(startIndex, endIndex) : rows,
    measureRow,
    topSpacerHeight: offsetAt(startIndex),
    bottomSpacerHeight: offsetAt(rows.length) - offsetAt(endIndex),
  }
}
