import { navigationGroups, categoryOf } from '../securityProfiles/categories'
import { TabBar } from '../../../components/templates/TabBar'
import styles from './SectionNavigation.module.css'

interface SectionNavigationProps {
  categoryChoices?: Record<string, string>
  categoryMapping?: Record<string, string[]>
  visibleObjectTabs: string[]
  activeObjectSection: string
  emptyTabCount: number
  emptyTabsVisible: boolean
  legendItems: Array<{ label: string; variant: string }>
  tabRawCount: (item: string) => number | null
  tabLabel: (item: string) => string
  onSelectSubsection: (item: string) => void
  onToggleEmptyTabs: () => void
}

export function SectionNavigation({
  categoryChoices,
  categoryMapping,
  visibleObjectTabs,
  activeObjectSection,
  emptyTabCount,
  emptyTabsVisible,
  legendItems,
  tabRawCount,
  tabLabel,
  onSelectSubsection,
  onToggleEmptyTabs,
}: SectionNavigationProps) {
  const groups = categoryChoices && navigationGroups(visibleObjectTabs, categoryChoices, categoryMapping)
  const current = groups?.find(group => group.items.includes(activeObjectSection))
  const secondary = current && current.items.length > 1 ? current.items : []
  const tabs = groups ? secondary : visibleObjectTabs
  return (
    <div className="report-navigation-stack">
      {groups && groups.length > 0 && (
        <TabBar
          ariaLabel="Categories"
          activeId={activeObjectSection}
          onChange={onSelectSubsection}
          tabs={groups.map((group) => {
            const selected = group === current
            const key = selected ? activeObjectSection : group.target
            const multi = group.items.length > 1
            const count = group.items.reduce((sum, item) => sum + (tabRawCount(item) ?? 0), 0)
            return {
              id: key,
              domId: multi ? 'category-' + encodeURIComponent(group.label) : 'subsection-tab-' + encodeURIComponent(key),
              ariaControls: 'subsection-panel-' + encodeURIComponent(key),
              label: categoryOf(key, categoryMapping) ? `${group.label} (${count})` : tabLabel(key),
              empty: !count,
            }
          })}
        />
      )}
      {(tabs.length > 0 || (emptyTabCount > 0 && legendItems.length === 0)) && (
        <div className={styles.tablistRow}>
          {!!tabs.length && (
            <TabBar
              ariaLabel="Source subsections"
              compact={Boolean(groups)}
              activeId={activeObjectSection}
              onChange={onSelectSubsection}
              tabs={tabs.map((item) => ({
                id: item,
                domId: `subsection-tab-${encodeURIComponent(item)}`,
                ariaControls: `subsection-panel-${encodeURIComponent(item)}`,
                label: tabLabel(item),
                empty: tabRawCount(item) === 0,
              }))}
            />
          )}

          {emptyTabCount > 0 && legendItems.length === 0 && (
            <button
              type="button"
              className={styles.emptyTabsToggle}
              aria-pressed={emptyTabsVisible}
              onClick={onToggleEmptyTabs}
            >
              {emptyTabsVisible ? `Hide empty tabs (${emptyTabCount})` : `+ Show empty tabs (${emptyTabCount})`}
            </button>
          )}
        </div>
      )}
      {legendItems.length > 0 && (
        <div className="fw-legend-bar">
          <div className="fw-legend" aria-label="Table color legend">
            {legendItems.map((item) => (
              <span key={item.label} className={`fw-legend-item fw-legend-${item.variant}`}>
                <span className="fw-legend-swatch" aria-hidden="true" />
                {item.label}
              </span>
            ))}
          </div>
          {emptyTabCount > 0 && (
            <button
              type="button"
              className={styles.emptyTabsToggle}
              aria-pressed={emptyTabsVisible}
              onClick={onToggleEmptyTabs}
            >
              {emptyTabsVisible ? `Hide empty tabs (${emptyTabCount})` : `+ Show empty tabs (${emptyTabCount})`}
            </button>
          )}
        </div>
      )}
    </div>
  )
}

;(SectionNavigation as { __reportExpandable?: boolean }).__reportExpandable = true
