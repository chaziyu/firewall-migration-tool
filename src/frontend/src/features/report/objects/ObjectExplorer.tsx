import type { ReactNode } from 'react'
import { ObjectNavigation, type ObjectNavigationItem } from './ObjectNavigation'
import styles from './ObjectExplorer.module.css'

export function ObjectExplorer({ enabled, items, activeKey, onSelect, onKeyDown, children }: {
  enabled: boolean
  items: ObjectNavigationItem[]
  activeKey: string
  onSelect: (key: string) => void
  onKeyDown: (event: React.KeyboardEvent<HTMLElement>) => void
  children: ReactNode
}) {
  if (!enabled) return <>{children}</>
  return <section className={styles.explorer} aria-label="Objects workspace">
    {ObjectNavigation({ items, activeKey, onSelect, onKeyDown })}
    <div className={styles.content}>{children}</div>
  </section>
}
