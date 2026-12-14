import { tabKeyboard } from '../../../components/common/tabKeyboard'

interface SectionNavigationProps {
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
  return (
    <>
      {(visibleObjectTabs.length > 0 || emptyTabCount > 0) && (
        <div className="fw-tablist-row">
          {!!visibleObjectTabs.length && (
            <nav className="report-object-tabs fw-tablist" role="tablist" aria-label="Source subsections" onKeyDown={tabKeyboard}>
              {visibleObjectTabs.map((item) => {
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
            </nav>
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
