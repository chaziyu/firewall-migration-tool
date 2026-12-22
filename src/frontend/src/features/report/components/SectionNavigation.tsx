import { navigationGroups, categoryOf } from '../securityProfiles/categories'
import { TabBar } from '../../../components/templates/TabBar'

interface SectionNavigationProps {
  categoryChoices?: Record<string, string>
  categoryMapping?: Record<string, string[]>
  visibleObjectTabs: string[]
  activeObjectSection: string
  legendItems: Array<{ label: string; variant: string }>
  tabRawCount: (item: string) => number | null
  tabLabel: (item: string) => string
  onSelectSubsection: (item: string) => void
}

export function SectionNavigation({
  categoryChoices,
  categoryMapping,
  visibleObjectTabs,
  activeObjectSection,
  legendItems,
  tabRawCount,
  tabLabel,
  onSelectSubsection,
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
            const counts = group.items.map(tabRawCount)
            const count = counts.reduce<number>((sum, value) => sum + (value ?? 0), 0)
            const hasUnknown = counts.some(value => value == null)
            return {
              id: key,
              domId: multi ? 'category-' + encodeURIComponent(group.label) : 'subsection-tab-' + encodeURIComponent(key),
              ariaControls: 'subsection-panel-' + encodeURIComponent(key),
              label: categoryOf(key, categoryMapping) ? (hasUnknown ? group.label : `${group.label} (${count})`) : tabLabel(key),
            }
          })}
        />
      )}
      {tabs.length > 0 && <TabBar
        ariaLabel="Source subsections"
        compact={Boolean(groups)}
        activeId={activeObjectSection}
        onChange={onSelectSubsection}
        tabs={tabs.map(item => ({
          id: item,
          domId: `subsection-tab-${encodeURIComponent(item)}`,
          ariaControls: `subsection-panel-${encodeURIComponent(item)}`,
          label: tabLabel(item),
        }))}
      />}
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
        </div>
      )}
    </div>
  )
}

;(SectionNavigation as { __reportExpandable?: boolean }).__reportExpandable = true
