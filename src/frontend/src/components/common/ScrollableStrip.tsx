import { useEffect, useRef, type HTMLAttributes } from 'react'
import styles from './ScrollableStrip.module.css'

function reveal(scroller: HTMLElement, item: HTMLElement) {
  const bounds = scroller.getBoundingClientRect()
  const target = item.getBoundingClientRect()
  if (target.left < bounds.left) scroller.scrollBy({ left: target.left - bounds.left })
  else if (target.right > bounds.right) scroller.scrollBy({ left: target.right - bounds.right })
}

type Props = HTMLAttributes<HTMLDivElement> & { activeKey?: string }

export function ScrollableStrip({ activeKey, className, children, onFocus, ...props }: Props) {
  const viewport = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const scroller = viewport.current
    const selected = scroller?.querySelector<HTMLElement>('[aria-selected="true"], [aria-pressed="true"]')
    if (!scroller || !selected) return
    const focused = scroller.ownerDocument.activeElement
    reveal(scroller, focused instanceof HTMLElement && scroller.contains(focused) ? focused : selected)
  }, [activeKey])

  return (
    <div className={styles.strip}>
      <div {...props} ref={viewport} className={[styles.viewport, className].filter(Boolean).join(' ')} onFocus={event => {
        if (event.target instanceof HTMLElement) reveal(event.currentTarget, event.target)
        onFocus?.(event)
      }}>{children}</div>
    </div>
  )
}
