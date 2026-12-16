import { ScrollableStrip } from '../common/ScrollableStrip'
import { tabKeyboard } from '../common/tabKeyboard'
import styles from './TabBar.module.css'

export type TabBarItem = {
  id: string
  label: string
  count?: number
  badge?: string
  disabled?: boolean
  domId?: string
  ariaControls?: string
  empty?: boolean
}

export type TabBarProps = {
  tabs: TabBarItem[]
  activeId: string
  activeIds?: string[]
  onChange: (id: string) => void
  ariaLabel?: string
  compact?: boolean
  selectionMode?: 'tab' | 'filter'
  className?: string
}

export function TabBar({
  tabs,
  activeId,
  activeIds,
  onChange,
  ariaLabel = 'Section tabs',
  compact = false,
  selectionMode = 'tab',
  className = '',
}: TabBarProps) {
  const rootClass = [styles.tabBar, compact ? styles.compact : '', className].filter(Boolean).join(' ')
  const isFilter = selectionMode === 'filter'

  return (
    <ScrollableStrip
      activeKey={activeIds ? activeIds.join(',') : activeId}
      className={rootClass}
      role={isFilter ? 'group' : 'tablist'}
      aria-label={ariaLabel}
      onKeyDown={isFilter ? undefined : tabKeyboard}
    >
      {tabs.map((tab) => {
        const selected = activeIds ? activeIds.includes(tab.id) : tab.id === activeId
        const tabClass = [
          styles.tab,
          selected ? styles.tabActive : '',
          tab.empty ? styles.tabEmpty : '',
        ].filter(Boolean).join(' ')
        const hasDecorations = typeof tab.count === 'number' || Boolean(tab.badge)
        return (
          <button
            key={tab.id}
            id={tab.domId}
            type="button"
            role={isFilter ? undefined : 'tab'}
            aria-controls={isFilter ? undefined : tab.ariaControls}
            aria-selected={isFilter ? undefined : selected}
            aria-pressed={isFilter ? selected : undefined}
            tabIndex={isFilter ? undefined : (selected ? 0 : -1)}
            disabled={tab.disabled}
            className={tabClass}
            onClick={() => onChange(tab.id)}
          >
            {hasDecorations ? (
              <>
                <span>{tab.label}</span>
                {typeof tab.count === 'number' && <span className={styles.count}>{tab.count}</span>}
                {tab.badge && <span className={styles.count}>{tab.badge}</span>}
              </>
            ) : (
              tab.label
            )}
          </button>
        )
      })}
    </ScrollableStrip>
  )
}
