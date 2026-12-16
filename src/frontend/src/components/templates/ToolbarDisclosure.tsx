import { useEffect, useRef, type ReactNode } from 'react'
import styles from './ToolbarDisclosure.module.css'

export function ToolbarDisclosure({ label, children, align = 'start' }: { label: string; children: ReactNode; align?: 'start' | 'end' }) {
  const ref = useRef<HTMLDetailsElement>(null)
  useEffect(() => {
    const close = (event: PointerEvent) => {
      const element = ref.current
      if (element?.open && event.target instanceof Node && !element.contains(event.target)) element.open = false
    }
    document.addEventListener('pointerdown', close)
    return () => document.removeEventListener('pointerdown', close)
  }, [])
  return <details ref={ref} className={[styles.disclosure, align === 'end' ? styles.end : ''].filter(Boolean).join(' ')}
    onKeyDown={event => {
      if (event.key === 'Escape' && event.currentTarget.open) {
        event.preventDefault()
        event.stopPropagation()
        event.currentTarget.open = false
        event.currentTarget.querySelector('summary')?.focus()
      }
    }}>
    <summary>{label}</summary>
    <div className={styles.panel}>{children}</div>
  </details>
}
