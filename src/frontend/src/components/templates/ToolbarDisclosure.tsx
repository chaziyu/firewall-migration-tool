import { useEffect, useRef, useState, type ReactNode } from 'react'
import styles from './ToolbarDisclosure.module.css'

export function ToolbarDisclosure({ label, children, align = 'start' }: { label: string; children: ReactNode; align?: 'start' | 'end' }) {
  const ref = useRef<HTMLDetailsElement>(null)
  const panelRef = useRef<HTMLDivElement>(null)
  const [flipBlock, setFlipBlock] = useState(false)
  const [shiftX, setShiftX] = useState(0)

  useEffect(() => {
    const close = (event: PointerEvent) => {
      const element = ref.current
      if (element?.open && event.target instanceof Node && !element.contains(event.target)) element.open = false
    }
    document.addEventListener('pointerdown', close)
    return () => document.removeEventListener('pointerdown', close)
  }, [])

  function syncPlacement() {
    const details = ref.current
    const panel = panelRef.current
    if (!details?.open || !panel) {
      setFlipBlock(false)
      setShiftX(0)
      return
    }
    const rect = panel.getBoundingClientRect()
    const vw = window.innerWidth
    const vh = window.innerHeight
    const margin = 12
    setFlipBlock(rect.bottom > vh - margin && details.getBoundingClientRect().top > rect.height + margin)
    let nextShift = 0
    if (rect.right > vw - margin) nextShift = vw - margin - rect.right
    else if (rect.left < margin) nextShift = margin - rect.left
    setShiftX(Math.round(nextShift))
  }

  return <details ref={ref} className={[styles.disclosure, align === 'end' ? styles.end : '', flipBlock ? styles.flipBlock : ''].filter(Boolean).join(' ')}
    onToggle={syncPlacement}
    onKeyDown={event => {
      if (event.key === 'Escape' && event.currentTarget.open) {
        event.preventDefault()
        event.stopPropagation()
        event.currentTarget.open = false
        event.currentTarget.querySelector('summary')?.focus()
      }
    }}>
    <summary>{label}</summary>
    <div ref={panelRef} className={styles.panel} style={shiftX ? { transform: `translateX(${shiftX}px)` } : undefined}>{children}</div>
  </details>
}
