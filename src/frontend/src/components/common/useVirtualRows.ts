import { useCallback, useEffect, useMemo, useRef, useState } from 'react'

// Bounds the initial render before the scroll container has been measured.
const DEFAULT_VIRTUAL_VIEWPORT_HEIGHT = 600

type RowRange = { startIndex: number; endIndex: number }

function visibleRange(count: number, rowHeight: number, threshold: number, overscan: number, top: number, height: number): RowRange {
  if (count <= threshold) return { startIndex: 0, endIndex: count }
  // Clamp to the last complete viewport, even if the browser reports an
  // overscrolled position or a transient offset beyond the current row extent.
  const boundedTop = Math.min(Math.max(0, top), Math.max(0, count * rowHeight - height))
  const first = Math.min(count, Math.floor(boundedTop / rowHeight))
  const last = Math.min(count, Math.max(first, Math.floor((boundedTop + height) / rowHeight)))
  return { startIndex: Math.max(0, first - overscan), endIndex: Math.min(count, last + overscan + 1) }
}

export function useVirtualRows<T>(
  rows: T[],
  rowHeight: number,
  threshold: number,
  overscan: number,
  resetKey: unknown,
) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const frame = useRef<number | null>(null)
  const viewportHeight = useRef(DEFAULT_VIRTUAL_VIEWPORT_HEIGHT)
  const previousDataset = useRef({ rows, resetKey })
  const count = rows.length
  const virtualize = count > threshold
  const [range, setRange] = useState(() => visibleRange(count, rowHeight, threshold, overscan, 0, DEFAULT_VIRTUAL_VIEWPORT_HEIGHT))

  const updateRange = useCallback((top: number, height: number) => {
    const next = visibleRange(count, rowHeight, threshold, overscan, top, height > 0 ? height : DEFAULT_VIRTUAL_VIEWPORT_HEIGHT)
    setRange(current => current.startIndex === next.startIndex && current.endIndex === next.endIndex ? current : next)
  }, [count, rowHeight, threshold, overscan])

  useEffect(() => {
    const element = wrapRef.current
    const previous = previousDataset.current
    // An equivalent array of immutable row references is not a new view.
    const changed = !Object.is(previous.resetKey, resetKey) ||
      (previous.rows !== rows && (previous.rows.length !== rows.length ||
        previous.rows.some((row, index) => !Object.is(row, rows[index]))))
    previousDataset.current = { rows, resetKey }
    if (frame.current !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(frame.current)
      frame.current = null
    }
    if (element) {
      if (changed) element.scrollTop = 0
      if (element.clientHeight > 0) viewportHeight.current = element.clientHeight
    }
    const reset = () => {
      frame.current = null
      updateRange(element?.scrollTop ?? 0, viewportHeight.current)
    }
    if (typeof requestAnimationFrame === 'function') frame.current = requestAnimationFrame(reset)
    else {
      let active = true
      queueMicrotask(() => { if (active) reset() })
      return () => { active = false }
    }
    return () => {
      if (frame.current !== null && typeof cancelAnimationFrame === 'function') cancelAnimationFrame(frame.current)
      frame.current = null
    }
  }, [rows, resetKey, updateRange])

  const hasRows = count > 0
  useEffect(() => {
    const element = wrapRef.current
    if (!element || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(() => {
      // A hidden inventory has no viewport; retain its last visible range.
      if (element.clientHeight <= 0) return
      viewportHeight.current = element.clientHeight
      updateRange(element.scrollTop, viewportHeight.current)
    })
    observer.observe(element)
    return () => observer.disconnect()
  }, [hasRows, updateRange])

  function onScroll(event: React.UIEvent<HTMLDivElement>) {
    if (!virtualize || frame.current !== null) return
    const target = event.currentTarget
    const apply = () => {
      frame.current = null
      // Read the latest position once per frame; never measure individual rows.
      if (target.clientHeight <= 0) return
      viewportHeight.current = target.clientHeight
      updateRange(target.scrollTop, viewportHeight.current)
    }
    if (typeof requestAnimationFrame === 'function') frame.current = requestAnimationFrame(apply)
    else apply()
  }

  const startIndex = virtualize ? Math.min(range.startIndex, Math.max(0, count - 1)) : 0
  const endIndex = virtualize ? Math.min(count, Math.max(startIndex + 1, range.endIndex)) : count
  const visibleRows = useMemo(() => virtualize ? rows.slice(startIndex, endIndex) : rows, [rows, virtualize, startIndex, endIndex])

  return {
    wrapRef,
    onScroll,
    virtualize,
    startIndex,
    visibleRows,
    topSpacerHeight: startIndex * rowHeight,
    bottomSpacerHeight: (count - endIndex) * rowHeight,
  }
}
