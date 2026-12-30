import { useCallback, useEffect, useMemo, useRef, useState } from 'react'

// Bounds the initial render before the scroll container has been measured.
const DEFAULT_VIRTUAL_VIEWPORT_HEIGHT = 600

type RowRange = { startIndex: number; endIndex: number }

// Binary search only when measured heights differ from the compact estimate.
function rowAt(offsets: Float64Array | null, rowHeight: number, count: number, offset: number): number {
  if (!offsets) return Math.min(count, Math.max(0, Math.floor(offset / rowHeight)))
  let low = 0, high = count
  while (low < high) {
    const mid = (low + high + 1) >>> 1
    if (offsets[mid] <= offset) low = mid
    else high = mid - 1
  }
  return low
}

function visibleRange(count: number, rowHeight: number, threshold: number, overscan: number, top: number, height: number, offsets: Float64Array | null = null): RowRange {
  if (count <= threshold) return { startIndex: 0, endIndex: count }
  // Clamp to the last complete viewport, even if the browser reports an
  // overscrolled position or a transient offset beyond the current row extent.
  const boundedTop = Math.min(Math.max(0, top), Math.max(0, (offsets?.[count] ?? count * rowHeight) - height))
  const first = rowAt(offsets, rowHeight, count, boundedTop)
  const last = Math.max(first, rowAt(offsets, rowHeight, count, boundedTop + height))
  return { startIndex: Math.max(0, first - overscan), endIndex: Math.min(count, last + overscan + 1) }
}

function buildOffsets(measurements: Map<number, number>, count: number, rowHeight: number, virtualize: boolean): Float64Array | null {
  if (!virtualize || !measurements.size) return null
  const result = new Float64Array(count + 1)
  for (let i = 0; i < count; i++) result[i + 1] = result[i] + (measurements.get(i) ?? rowHeight)
  return result
}

export function useVirtualRows<T>(
  rows: T[],
  rowHeight: number,
  threshold: number,
  overscan: number,
  resetKey: unknown,
  layoutKey?: string,
) {
  const wrapRef = useRef<HTMLDivElement>(null)
  const frame = useRef<number | null>(null)
  const viewportHeight = useRef(DEFAULT_VIRTUAL_VIEWPORT_HEIGHT)
  const previousDataset = useRef({ rows, resetKey, layoutKey })
  const lastWidth = useRef(0)
  const measurements = useRef(new Map<number, number>())
  const [measuredState, setMeasuredState] = useState<{ count: number; rowHeight: number; virtualize: boolean; offsets: Float64Array | null }>({
    count: rows.length, rowHeight, virtualize: rows.length > threshold, offsets: null,
  })
  const pendingAnchor = useRef<{ index: number; within: number } | null>(null)
  const count = rows.length
  const virtualize = count > threshold
  const [resolvedRowHeight, setResolvedRowHeight] = useState(rowHeight)
  const effectiveRowHeight = resolvedRowHeight > 0 ? resolvedRowHeight : rowHeight
  const offsets = virtualize && measuredState.count === count && measuredState.rowHeight === effectiveRowHeight && measuredState.virtualize
    ? measuredState.offsets
    : null
  const syncOffsets = useCallback(() => {
    setMeasuredState({
      count,
      rowHeight: effectiveRowHeight,
      virtualize,
      offsets: buildOffsets(measurements.current, count, effectiveRowHeight, virtualize),
    })
  }, [count, effectiveRowHeight, virtualize])
  const [range, setRange] = useState(() => visibleRange(count, effectiveRowHeight, threshold, overscan, 0, DEFAULT_VIRTUAL_VIEWPORT_HEIGHT))

  const updateRange = useCallback((top: number, height: number) => {
    const next = visibleRange(count, effectiveRowHeight, threshold, overscan, top, height > 0 ? height : DEFAULT_VIRTUAL_VIEWPORT_HEIGHT, offsets)
    setRange(current => current.startIndex === next.startIndex && current.endIndex === next.endIndex ? current : next)
  }, [count, effectiveRowHeight, threshold, overscan, offsets])

  useEffect(() => {
    const element = wrapRef.current
    if (!element || typeof getComputedStyle !== 'function') return
    const cssVal = getComputedStyle(element).getPropertyValue('--data-row-height').trim()
    const parsed = Number.parseFloat(cssVal)
    if (Number.isFinite(parsed) && parsed > 0 && Math.abs(parsed - effectiveRowHeight) >= 0.5) {
      setResolvedRowHeight(parsed)
    }
  }, [effectiveRowHeight, wrapRef])

  useEffect(() => {
    const element = wrapRef.current
    const previous = previousDataset.current
    // An equivalent array of immutable row references is not a new view.
    const changed = !Object.is(previous.resetKey, resetKey) ||
      (previous.rows !== rows && (previous.rows.length !== rows.length ||
        previous.rows.some((row, index) => !Object.is(row, rows[index]))))
    const geometryChanged = previous.layoutKey !== layoutKey
    previousDataset.current = { rows, resetKey, layoutKey }
    const resettingMeasurements = (changed || geometryChanged) && measurements.current.size > 0
    if (resettingMeasurements) {
      if (!changed && element) {
        const index = rowAt(offsets, effectiveRowHeight, count, element.scrollTop)
        pendingAnchor.current = { index, within: element.scrollTop - (offsets?.[index] ?? index * effectiveRowHeight) }
      }
      measurements.current.clear()
      syncOffsets()
    }
    if (changed) pendingAnchor.current = null
    if (frame.current !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(frame.current)
      frame.current = null
    }
    if (element) {
      if (changed) element.scrollTop = 0
      else if (!resettingMeasurements && pendingAnchor.current) {
        const { index, within } = pendingAnchor.current
        pendingAnchor.current = null
        element.scrollTop = (offsets?.[index] ?? index * effectiveRowHeight) + within
      }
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
  }, [rows, resetKey, layoutKey, updateRange, offsets, effectiveRowHeight, count, syncOffsets])

  const hasRows = count > 0
  useEffect(() => {
    const element = wrapRef.current
    if (!element || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(() => {
      // A hidden inventory has no viewport; retain its last visible range.
      if (element.clientHeight <= 0) return
      viewportHeight.current = element.clientHeight
      if (layoutKey !== undefined && lastWidth.current && lastWidth.current !== element.clientWidth && measurements.current.size) {
        const index = rowAt(offsets, effectiveRowHeight, count, element.scrollTop)
        pendingAnchor.current = { index, within: element.scrollTop - (offsets?.[index] ?? index * effectiveRowHeight) }
        measurements.current.clear()
        syncOffsets()
      }
      lastWidth.current = element.clientWidth
      updateRange(element.scrollTop, viewportHeight.current)
    })
    observer.observe(element)
    return () => observer.disconnect()
  }, [hasRows, updateRange, layoutKey, offsets, effectiveRowHeight, count, syncOffsets])

  function onScroll(event: React.UIEvent<HTMLDivElement>) {
    if (!virtualize || frame.current !== null) return
    const target = event.currentTarget
    const apply = () => {
      frame.current = null
      // Read the latest position once per frame; row sizes are observed separately.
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

  // One observer for the mounted window only. Unknown rows retain the CSS row-height
  // estimate; measured rows supply exact spacers, including fractional zoom.
  useEffect(() => {
    const element = wrapRef.current
    if (!element || !virtualize || layoutKey === undefined || typeof ResizeObserver === 'undefined') return
    const observer = new ResizeObserver(entries => {
      if (element.clientHeight <= 0) return
      let changed = false
      for (const entry of entries) {
        const node = entry.target as HTMLElement
        const index = Number(node.dataset.virtualRow)
        if (!Number.isInteger(index) || index < 0 || index >= count) continue
        const height = node.getBoundingClientRect().height
        if (!Number.isFinite(height) || height <= 0) continue
        const previous = measurements.current.get(index) ?? effectiveRowHeight
        if (Math.abs(previous - height) < 0.1) continue
        if (Math.abs(height - effectiveRowHeight) < 0.1) measurements.current.delete(index)
        else measurements.current.set(index, height)
        changed = true
      }
      if (changed) {
        // Preserve the viewport's leading row when heights above it change.
        const index = rowAt(offsets, effectiveRowHeight, count, element.scrollTop)
        pendingAnchor.current = { index, within: element.scrollTop - (offsets?.[index] ?? index * effectiveRowHeight) }
        syncOffsets()
      }
    })
    element.querySelectorAll<HTMLElement>('tr[data-virtual-row]').forEach(node => observer.observe(node))
    return () => observer.disconnect()
  }, [rows, startIndex, endIndex, virtualize, layoutKey, offsets, count, effectiveRowHeight, syncOffsets])

  return {
    wrapRef,
    onScroll,
    virtualize,
    startIndex,
    visibleRows,
    topSpacerHeight: offsets?.[startIndex] ?? startIndex * effectiveRowHeight,
    bottomSpacerHeight: offsets ? offsets[count] - offsets[endIndex] : (count - endIndex) * effectiveRowHeight,
  }
}
