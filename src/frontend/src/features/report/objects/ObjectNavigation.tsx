import { objectCategory } from './objectTypes'
import styles from './ObjectExplorer.module.css'

export type ObjectNavigationItem = { key: string; label: string; count: number; empty: boolean }

export function ObjectNavigation({ items, activeKey, onSelect, onKeyDown }: {
  items: ObjectNavigationItem[]
  activeKey: string
  onSelect: (key: string) => void
  onKeyDown: (event: React.KeyboardEvent<HTMLElement>) => void
}) {
  const groups = new Map<string, ObjectNavigationItem[]>()
  for (const item of items) {
    const category = objectCategory(item.key)
    groups.set(category, [...(groups.get(category) ?? []), item])
  }
  return <nav className={styles.navigation} role="tablist" aria-label="Object categories" onKeyDown={onKeyDown}>
    {[...groups].map(([category, entries]) => <section key={category} className={styles.navigationGroup} aria-label={category}>
      <h3>{category}</h3>
      <div>
        {entries.map((item) => <button
          key={item.key}
          type="button"
          role="tab"
          id={`subsection-tab-${encodeURIComponent(item.key)}`}
          aria-controls={`subsection-panel-${encodeURIComponent(item.key)}`}
          aria-selected={activeKey === item.key}
          tabIndex={activeKey === item.key ? 0 : -1}
          className={`${styles.navItem}${activeKey === item.key ? ` ${styles.active}` : ''}${item.empty ? ` ${styles.empty}` : ''}`}
          onClick={() => onSelect(item.key)}
        >{item.label}</button>)}
      </div>
    </section>)}
  </nav>
}
