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
  icon?: 'table' | 'diagram' | 'list'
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
  variant?: 'segmented'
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
  variant,
}: TabBarProps) {
  const rootClass = [styles.tabBar, compact ? styles.compact : '', className].filter(Boolean).join(' ')
  const isFilter = selectionMode === 'filter'

  if (variant === 'segmented') return (
    <div role="group" aria-label={ariaLabel} className={[styles.segmented, className].filter(Boolean).join(' ')}>
      {tabs.map(tab => {
        const selected = activeIds ? activeIds.includes(tab.id) : tab.id === activeId
        return <button key={tab.id} type="button" aria-pressed={selected} disabled={tab.disabled}
          className={styles.segment} onClick={() => onChange(tab.id)}>
          {tab.icon && <ViewIcon kind={tab.icon} />}
          <span>{tab.label}</span>
          <svg aria-hidden="true" className={styles.segmentCheck} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.8"><path d="m3 8 3 3 7-7" /></svg>
        </button>
      })}
    </div>
  )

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

function ViewIcon({ kind }: { kind: 'table' | 'diagram' | 'list' }) {
  return <svg aria-hidden="true" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    {kind === 'table' ? <><rect x="3" y="4" width="14" height="12" rx="1.5" /><path d="M3 8h14M3 12h14M9 8v8" /></>
      : kind === 'diagram' ? <><rect x="7" y="2" width="6" height="5" rx="1" /><rect x="2" y="13" width="6" height="5" rx="1" /><rect x="12" y="13" width="6" height="5" rx="1" /><path d="M10 7v3H5v3m5-3h5v3" /></>
      : <><path d="M7 5h10M7 10h10M7 15h10" /><path d="M3 5h1M3 10h1M3 15h1" /></>}
  </svg>
}
