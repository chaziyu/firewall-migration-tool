import { navigationGroups, categoryOf } from '../securityProfiles/categories'
import { TabBar } from '../../../components/templates/TabBar'
import { fmcSettingsTabId, settingsTabs, type SettingsTab } from '../fmcSettingsPresentation'

interface SectionNavigationProps {
  categoryChoices?: Record<string, string>
  categoryMapping?: Record<string, string[]>
  hideCategoryCounts?: boolean
  visibleObjectTabs: string[]
  activeObjectSection: string
  tabRawCount: (item: string) => number | null
  tabLabel: (item: string) => string
  onSelectSubsection: (item: string) => void
  fmcSettingsTab?: SettingsTab
  onFmcSettingsTabChange?: (tab: SettingsTab) => void
}

export function SectionNavigation({
  categoryChoices,
  categoryMapping,
  hideCategoryCounts = false,
  visibleObjectTabs,
  activeObjectSection,
  tabRawCount,
  tabLabel,
  onSelectSubsection,
  fmcSettingsTab,
  onFmcSettingsTabChange,
}: SectionNavigationProps) {
  if (fmcSettingsTab && onFmcSettingsTabChange && visibleObjectTabs.includes('fmc_system_configuration')) {
    const tabs = visibleObjectTabs.flatMap(item => item === 'fmc_system_configuration'
      ? settingsTabs.map(tab => ({ id: fmcSettingsTabId(tab), label: tab,
        domId: `subsection-tab-${encodeURIComponent(fmcSettingsTabId(tab))}`,
        ariaControls: `subsection-panel-${encodeURIComponent(fmcSettingsTabId(tab))}` }))
      : [{ id: item, label: tabLabel(item), domId: `subsection-tab-${encodeURIComponent(item)}`,
        ariaControls: `subsection-panel-${encodeURIComponent(item)}` }])
    return <div className="report-navigation-stack"><TabBar ariaLabel="System and logs subsections"
      activeId={activeObjectSection === 'fmc_system_configuration' ? fmcSettingsTabId(fmcSettingsTab) : activeObjectSection}
      tabs={tabs} onChange={id => {
        const tab = settingsTabs.find(item => fmcSettingsTabId(item) === id)
        if (tab) {
          onFmcSettingsTabChange(tab)
          if (activeObjectSection !== 'fmc_system_configuration') onSelectSubsection('fmc_system_configuration')
        } else onSelectSubsection(id)
      }} /></div>
  }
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
              label: hideCategoryCounts ? (multi ? group.label : tabLabel(key)) : categoryOf(key, categoryMapping) ? (hasUnknown ? group.label : `${group.label} (${count})`) : tabLabel(key),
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

    </div>
  )
}

;(SectionNavigation as { __reportExpandable?: boolean }).__reportExpandable = true
