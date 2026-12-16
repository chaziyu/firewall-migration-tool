import { navigationGroups, categoryOf } from '../securityProfiles/categories'
import { ScrollableStrip } from '../../../components/common/ScrollableStrip'
import { tabKeyboard } from '../../../components/common/tabKeyboard'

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
    <>
      {groups && groups.length > 0 && <ScrollableStrip activeKey={activeObjectSection} className="report-object-tabs fw-tablist profile-categories" role="tablist" aria-label="Categories" onKeyDown={tabKeyboard}>
        {groups.map(group => {
          const selected = group === current
          const key = selected ? activeObjectSection : group.target
          const multi = group.items.length > 1
          const count = group.items.reduce((sum, item) => sum + (tabRawCount(item) ?? 0), 0)
          return <button type="button" role="tab" key={group.label}
            id={multi ? 'category-' + encodeURIComponent(group.label) : 'subsection-tab-' + encodeURIComponent(key)}
            aria-controls={'subsection-panel-' + encodeURIComponent(key)}
            tabIndex={selected ? 0 : -1} aria-selected={selected}
            className={`fw-tab-btn${selected ? ' active' : ''}${!count ? ' fw-tab-btn--empty' : ''}`}
            onClick={() => onSelectSubsection(key)}>
            {categoryOf(key, categoryMapping) ? `${group.label} (${count})` : tabLabel(key)}
          </button>
        })}
      </ScrollableStrip>}
      {(tabs.length > 0 || (emptyTabCount > 0 && legendItems.length === 0)) && (
        <div className="fw-tablist-row">
          {!!tabs.length && (
            <ScrollableStrip activeKey={activeObjectSection} className="report-object-tabs fw-tablist" role="tablist" aria-label="Source subsections" onKeyDown={tabKeyboard}>
              {tabs.map((item) => {
                const isEmpty = tabRawCount(item) === 0
                return (
                  <button
                    type="button"
                    role="tab"
                    id={`subsection-tab-${encodeURIComponent(item)}`}
                    aria-controls={`subsection-panel-${encodeURIComponent(item)}`}
                    tabIndex={activeObjectSection === item ? 0 : -1}
                    aria-selected={activeObjectSection === item}
                    className={`fw-tab-btn${activeObjectSection === item ? ' active' : ''}${isEmpty ? ' fw-tab-btn--empty' : ''}`}
                    key={item}
                    onClick={() => onSelectSubsection(item)}
                  >
                    {tabLabel(item)}
                  </button>
                )
              })}
            </ScrollableStrip>
          )}

          {emptyTabCount > 0 && legendItems.length === 0 && (
            <button
              type="button"
              className="fw-empty-tabs-toggle"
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
              className="fw-empty-tabs-toggle"
              aria-pressed={emptyTabsVisible}
              onClick={onToggleEmptyTabs}
            >
              {emptyTabsVisible ? `Hide empty tabs (${emptyTabCount})` : `+ Show empty tabs (${emptyTabCount})`}
            </button>
          )}
        </div>
      )}
    </>
  )
}

;(SectionNavigation as { __reportExpandable?: boolean }).__reportExpandable = true
