import { ScrollableStrip } from '../common/ScrollableStrip'
import { tabKeyboard } from '../common/tabKeyboard'
import styles from './TabBar.module.css'

export type TabBarItem = {
  id: string
  label: string
  count?: number
  badge?: string
  disabled?: boolean
}

export type TabBarProps = {
  tabs: TabBarItem[]
  activeId: string
  onChange: (id: string) => void
  ariaLabel?: string
  compact?: boolean
  className?: string
}

export function TabBar({
  tabs,
  activeId,
  onChange,
  ariaLabel = 'Section tabs',
  compact = false,
  className = '',
}: TabBarProps) {
  const rootClass = [styles.tabBar, compact ? styles.compact : '', className].filter(Boolean).join(' ')

  return (
    <ScrollableStrip
      activeKey={activeId}
      className={rootClass}
      role="tablist"
      aria-label={ariaLabel}
      onKeyDown={tabKeyboard}
    >
      {tabs.map((tab) => {
        const selected = tab.id === activeId
        const tabClass = [styles.tab, selected ? styles.tabActive : ''].filter(Boolean).join(' ')
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            disabled={tab.disabled}
            className={tabClass}
            onClick={() => onChange(tab.id)}
          >
            <span>{tab.label}</span>
            {typeof tab.count === 'number' && <span className={styles.count}>{tab.count}</span>}
            {tab.badge && <span className={styles.count}>{tab.badge}</span>}
          </button>
        )
      })}
    </ScrollableStrip>
  )
}
