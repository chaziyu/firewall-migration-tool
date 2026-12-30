import type { ReactNode } from 'react'
import { navigationGroups, categoryOf } from '../securityProfiles/categories'
import { TabBar } from '../../../components/templates/TabBar'
import { fmcSettingsCategory, fmcSettingsTabId, settingsTabs, type SettingsTab } from '../fmcSettingsPresentation'
import { SYSTEM_LOG_CATEGORIES } from '../presentation/sectionGrouping'

// Use the same system categories as FortiGate. These IDs select views of the
// archived FMC settings section and never become source section keys.
const fmcSystemCategories = Object.fromEntries(Object.entries(SYSTEM_LOG_CATEGORIES).map(([category, keys]) => [
  category, [...settingsTabs.filter(tab => fmcSettingsCategory[tab] === category).map(fmcSettingsTabId),
    ...keys.filter(key => key !== 'fmc_system_configuration')],
])) as Record<string, string[]>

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
  secondaryActions?: ReactNode
  secondaryActionsRef?: (node: HTMLDivElement | null) => void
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
  secondaryActions,
  secondaryActionsRef,
}: SectionNavigationProps) {
  const useFmcSystemLayout = Boolean(fmcSettingsTab && onFmcSettingsTabChange && visibleObjectTabs.includes('fmc_system_configuration'))
  const mapping = useFmcSystemLayout ? fmcSystemCategories : categoryMapping
  const visible = useFmcSystemLayout ? visibleObjectTabs.flatMap(key => key === 'fmc_system_configuration'
    ? settingsTabs.map(fmcSettingsTabId) : [key]) : visibleObjectTabs
  const active = useFmcSystemLayout && activeObjectSection === 'fmc_system_configuration'
    ? fmcSettingsTabId(fmcSettingsTab!) : activeObjectSection
  const choices = { ...categoryChoices }
  if (useFmcSystemLayout && fmcSettingsTab) {
    if (activeObjectSection === 'fmc_system_configuration') {
      const category = categoryOf(active, mapping)
      if (category) choices[category] = active
    }
  }
  const select = (id: string) => {
    const tab = useFmcSystemLayout && settingsTabs.find(item => fmcSettingsTabId(item) === id)
    if (tab && onFmcSettingsTabChange) {
      onFmcSettingsTabChange(tab)
      if (activeObjectSection !== 'fmc_system_configuration') onSelectSubsection('fmc_system_configuration')
    } else onSelectSubsection(id)
  }
  const label = (id: string) => useFmcSystemLayout
    ? settingsTabs.find(tab => fmcSettingsTabId(tab) === id) ?? tabLabel(id) : tabLabel(id)
  const groups = (categoryChoices || useFmcSystemLayout) && navigationGroups(visible, choices, mapping)
  const current = groups && groups.find(group => group.items.includes(active))
  const secondary = current && current.items.length > 1 ? current.items : []
  const tabs = groups ? secondary : visible
  return (
    <div className="report-navigation-stack">
      {groups && groups.length > 0 && (
        <TabBar
          ariaLabel="Categories"
          activeId={active}
          onChange={select}
          tabs={groups.map((group) => {
            const selected = group === current
            const key = selected ? active : group.target
            const multi = group.items.length > 1
            const counts = group.items.map(tabRawCount)
            const count = counts.reduce<number>((sum, value) => sum + (value ?? 0), 0)
            const hasUnknown = counts.some(value => value == null)
            return {
              id: key,
              domId: multi ? 'category-' + encodeURIComponent(group.label) : 'subsection-tab-' + encodeURIComponent(key),
              ariaControls: 'subsection-panel-' + encodeURIComponent(key),
              label: useFmcSystemLayout ? (group.label === 'HA' ? 'HA Configuration' : group.label) : hideCategoryCounts ? (multi ? group.label : label(key)) : categoryOf(key, mapping) ? (hasUnknown ? group.label : `${group.label} (${count})`) : label(key),
            }
          })}
        />
      )}
      {tabs.length > 0 && (() => {
        const subTabs = <TabBar
          ariaLabel="Source subsections"
          compact={Boolean(groups)}
          activeId={active}
          onChange={select}
          tabs={tabs.map(item => ({
            id: item,
            domId: `subsection-tab-${encodeURIComponent(item)}`,
            ariaControls: `subsection-panel-${encodeURIComponent(item)}`,
            label: label(item),
          }))}
        />
        return (secondaryActions || secondaryActionsRef) ? (
          <div className="report-secondary-nav-row">
            <div className="report-secondary-nav-tabs">{subTabs}</div>
            <div className="report-secondary-nav-actions" ref={secondaryActionsRef}>{secondaryActions}</div>
          </div>
        ) : subTabs
      })()}

    </div>
  )
}

;(SectionNavigation as { __reportExpandable?: boolean }).__reportExpandable = true
