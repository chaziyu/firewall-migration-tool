import { useEffect, useRef, useState, type KeyboardEvent, type MouseEvent, type PointerEvent, type SyntheticEvent } from 'react'

const DEFAULT_WIDTH = 400
const MIN_WIDTH = 320
const MAX_WIDTH = 600

function clampInspectorWidth(width: number, minWidth = MIN_WIDTH, maxWidth = MAX_WIDTH): number {
  const viewportMax =
    typeof window !== 'undefined' && typeof window.innerWidth === 'number'
      ? Math.max(minWidth, Math.min(maxWidth, window.innerWidth - 36))
      : maxWidth
  return Math.round(Math.min(viewportMax, Math.max(minWidth, width)))
}

export function useInspectorDialog({
  onClose,
  resetKey,
  contentSelector = '.finding-inspector-content',
  defaultWidth = DEFAULT_WIDTH,
  minWidth = MIN_WIDTH,
  maxWidth = MAX_WIDTH,
}: {
  onClose: () => void
  resetKey?: unknown
  contentSelector?: string
  defaultWidth?: number
  minWidth?: number
  maxWidth?: number
}) {
  const dialogRef = useRef<HTMLDialogElement>(null)
  const closeRequested = useRef(false)
  const closeTimerRef = useRef<number | null>(null)
  const latestOnClose = useRef(onClose)
  useEffect(() => { latestOnClose.current = onClose }, [onClose])
  const dragCleanupRef = useRef<(() => void) | null>(null)
  const rafRef = useRef<number | null>(null)
  const [width, setWidth] = useState(defaultWidth)
  const [resizing, setResizing] = useState(false)
  const [mobile, setMobile] = useState(() =>
    typeof window !== 'undefined' && typeof window.matchMedia === 'function'
      ? window.matchMedia('(max-width: 760px)').matches
      : false,
  )

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return
    const media = window.matchMedia('(max-width: 760px)')
    const update = () => setMobile(media.matches)
    media.addEventListener('change', update)
    return () => media.removeEventListener('change', update)
  }, [])

  useEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    const trigger = typeof document !== 'undefined' ? (document.activeElement as HTMLElement | null) : null
    if (mobile && typeof dialog.showModal === 'function') dialog.showModal()
    else if (!mobile && typeof dialog.show === 'function') dialog.show()
    dialog.querySelector<HTMLButtonElement>('[data-close]')?.focus()
    return () => {
      if (typeof dialog.close === 'function' && dialog.open) dialog.close()
      if (trigger?.isConnected) trigger.focus()
    }
  }, [mobile])

  useEffect(() => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current)
      closeTimerRef.current = null
    }
    closeRequested.current = false
    dialogRef.current?.removeAttribute('data-closing')
    const content = dialogRef.current?.querySelector<HTMLElement>(contentSelector)
    if (!content) return
    content.scrollTop = 0
    content.querySelectorAll<HTMLDetailsElement>('details[open]:not([data-preserve-open])').forEach((details) => {
      details.open = false
    })
  }, [resetKey, contentSelector])

  useEffect(() => () => {
    if (closeTimerRef.current !== null) window.clearTimeout(closeTimerRef.current)
    dragCleanupRef.current?.()
    dragCleanupRef.current = null
    if (rafRef.current !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafRef.current)
      rafRef.current = null
    }
  }, [])

  function requestClose() {
    if (closeRequested.current) return
    closeRequested.current = true
    const dialog = dialogRef.current
    if (!dialog?.open || typeof window.matchMedia !== 'function' || window.matchMedia('(prefers-reduced-motion: reduce)').matches || !dialog.classList.contains('fw-inspector-drawer')) {
      latestOnClose.current()
      return
    }
    dialog.setAttribute('data-closing', '')
    const duration = window.getComputedStyle(dialog).animationDuration.split(',')[0].trim()
    const ms = Number.parseFloat(duration) * (duration.endsWith('ms') ? 1 : 1000)
    closeTimerRef.current = window.setTimeout(() => {
      closeTimerRef.current = null
      latestOnClose.current()
    }, Number.isFinite(ms) ? ms : 0)
  }

  function startResize(event: PointerEvent<HTMLButtonElement>) {
    if (event.button !== 0 || mobile) return
    event.preventDefault()
    event.stopPropagation()
    dragCleanupRef.current?.()
    const startX = event.clientX
    const startWidth = width
    const handle = event.currentTarget
    const pointerId = event.pointerId
    try { handle.setPointerCapture(pointerId) } catch { return }
    setResizing(true)

    const onPointerMove = (moveEvent: globalThis.PointerEvent) => {
      if (moveEvent.pointerId !== pointerId) return
      const nextWidth = clampInspectorWidth(startWidth + (startX - moveEvent.clientX), minWidth, maxWidth)
      if (typeof requestAnimationFrame === 'function') {
        if (rafRef.current !== null) cancelAnimationFrame(rafRef.current)
        rafRef.current = requestAnimationFrame(() => {
          rafRef.current = null
          setWidth(nextWidth)
        })
      } else {
        setWidth(nextWidth)
      }
    }

    const cleanup = () => {
      setResizing(false)
      handle.removeEventListener('pointermove', onPointerMove)
      handle.removeEventListener('pointerup', cleanup)
      handle.removeEventListener('pointercancel', cleanup)
      handle.removeEventListener('lostpointercapture', cleanup)
      try { if (handle.hasPointerCapture(pointerId)) handle.releasePointerCapture(pointerId) } catch { /* Already released. */ }
      if (dragCleanupRef.current === cleanup) dragCleanupRef.current = null
    }

    dragCleanupRef.current = cleanup
    handle.addEventListener('pointermove', onPointerMove)
    handle.addEventListener('pointerup', cleanup)
    handle.addEventListener('pointercancel', cleanup)
    handle.addEventListener('lostpointercapture', cleanup)
  }

  function onResizeKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    if (mobile) return
    const step = event.shiftKey ? 32 : 8
    if (event.key === 'ArrowLeft') {
      event.preventDefault()
      setWidth((prev) => clampInspectorWidth(prev + step, minWidth, maxWidth))
    } else if (event.key === 'ArrowRight') {
      event.preventDefault()
      setWidth((prev) => clampInspectorWidth(prev - step, minWidth, maxWidth))
    } else if (event.key === 'Home') {
      event.preventDefault()
      setWidth(clampInspectorWidth(maxWidth, minWidth, maxWidth))
    } else if (event.key === 'End') {
      event.preventDefault()
      setWidth(minWidth)
    }
  }

  const dialogProps = {
    ref: dialogRef,
    style: !mobile ? { width: `${clampInspectorWidth(width, minWidth, maxWidth)}px` } : undefined,
    onClickCapture: (event: MouseEvent<HTMLDialogElement>) => {
      if (closeRequested.current || (event.target instanceof Element && event.target.closest('[data-close]'))) {
        event.preventDefault()
        event.stopPropagation()
        requestClose()
      }
    },
    onCancel: (event: SyntheticEvent<HTMLDialogElement>) => {
      event.preventDefault()
      requestClose()
    },
    onKeyDown: (event: KeyboardEvent<HTMLDialogElement>) => {
      if (event.key === 'Escape') {
        event.preventDefault()
        requestClose()
        return
      }
      if (closeRequested.current) { event.preventDefault(); event.stopPropagation(); return }
      if (event.key !== 'Tab' || !mobile) return
      const controls = [...event.currentTarget.querySelectorAll<HTMLElement>('button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), a[href], summary, [tabindex="0"]')]
        .filter((element) => element.getClientRects().length)
      const first = controls[0]
      const last = controls.at(-1)
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault()
        last?.focus()
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first?.focus()
      }
    },
  }

  const resizeHandleProps = mobile
    ? null
    : {
        type: 'button' as const,
        role: 'separator' as const,
        'aria-orientation': 'vertical' as const,
        'aria-label': 'Resize inspector drawer',
        'aria-valuemin': minWidth,
        'aria-valuemax': maxWidth,
        'aria-valuenow': clampInspectorWidth(width, minWidth, maxWidth),
        'aria-valuetext': `${clampInspectorWidth(width, minWidth, maxWidth)} pixels`,
        title: 'Drag or use Left/Right arrows to resize. Double-click to reset.',
        onPointerDown: startResize,
        onKeyDown: onResizeKeyDown,
        onDoubleClick: () => setWidth(defaultWidth),
      }

  return {
    dialogRef,
    mobile,
    width: clampInspectorWidth(width, minWidth, maxWidth),
    resizing,
    dialogProps,
    resizeHandleProps,
  }
}
