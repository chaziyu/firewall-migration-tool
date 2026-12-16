import { useEffect, useRef, useState, type HTMLAttributes } from 'react'
import styles from './ScrollableStrip.module.css'

type Props = HTMLAttributes<HTMLDivElement> & { activeKey?: string }

export function ScrollableStrip({ activeKey, className, children, ...props }: Props) {
  const outer = useRef<HTMLDivElement>(null)
  const viewport = useRef<HTMLDivElement>(null)
  const [edges, setEdges] = useState({ overflow: false, left: false, right: false })

  useEffect(() => {
    const root = outer.current
    const scroller = viewport.current
    if (!root || !scroller) return
    const sync = () => {
      const overflow = scroller.scrollWidth > root.clientWidth + 1
      const left = overflow && scroller.scrollLeft > 1
      const right = overflow && scroller.scrollLeft + scroller.clientWidth < scroller.scrollWidth - 1
      setEdges(prev => prev.overflow === overflow && prev.left === left && prev.right === right ? prev : { overflow, left, right })
    }
    sync()
    scroller.addEventListener('scroll', sync, { passive: true })
    const resize = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(sync) : null
    resize?.observe(root)
    resize?.observe(scroller)
    const mutation = new MutationObserver(sync)
    mutation.observe(scroller, { childList: true, subtree: true, characterData: true })
    return () => {
      scroller.removeEventListener('scroll', sync)
      resize?.disconnect()
      mutation.disconnect()
    }
  }, [])

  useEffect(() => {
    const scroller = viewport.current
    const selected = scroller?.querySelector<HTMLElement>('[aria-selected="true"], [aria-pressed="true"]')
    if (!scroller || !selected) return
    const bounds = scroller.getBoundingClientRect()
    const item = selected.getBoundingClientRect()
    if (item.left < bounds.left) scroller.scrollBy({ left: item.left - bounds.left })
    else if (item.right > bounds.right) scroller.scrollBy({ left: item.right - bounds.right })
  }, [activeKey, edges.overflow])

  function move(direction: number) {
    const scroller = viewport.current
    if (scroller) scroller.scrollBy({ left: direction * Math.max(80, scroller.clientWidth * 0.65), behavior: 'auto' })
  }

  return (
    <div ref={outer} className={styles.strip}>
      {edges.overflow && <button type="button" className={styles.arrow} disabled={!edges.left} aria-label="Scroll navigation left" onClick={() => move(-1)}>‹</button>}
      <div {...props} ref={viewport} className={[styles.viewport, className].filter(Boolean).join(' ')}>{children}</div>
      {edges.overflow && <button type="button" className={styles.arrow} disabled={!edges.right} aria-label="Scroll navigation right" onClick={() => move(1)}>›</button>}
    </div>
  )
}
