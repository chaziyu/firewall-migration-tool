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
) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const rafRef = useRef<number | null>(null)
  const [measuredRows, setMeasuredRows] = useState<{ rows: T[]; resetKey: unknown; heights: Map<number, number> }>({
    rows,
    resetKey,
    heights: new Map(),
  })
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
      setScrollState((current) => (current.viewportHeight === nextHeight
        ? current
        : { ...current, viewportHeight: nextHeight }))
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
