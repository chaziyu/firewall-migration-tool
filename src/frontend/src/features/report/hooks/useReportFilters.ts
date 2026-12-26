import { useCallback, useDeferredValue, useMemo, useState } from 'react'
import type { SourcePreviewData } from '../../source/types'
import { defaultColumns, restoreColumnSelection, rowColumns } from '../presentation/columns'
import { rowSubtypeId, subtypeFilterTabs } from '../presentation/sectionGrouping'
import { isScopedSettingsSection } from '../presentation/singleton'
import { defaultPolicyOrder } from '../presentation/policyOrder'
import { compareInterfaceNames, interfaceTopologyRows, interfaceTopologyViewRows } from '../presentation/topology'
import { cellSummary, reportSearchText } from '../reportFormatting'
import { addressKindLabel, numericAddressKey } from '../objects/objectTypes'
import {
  EMPTY_ADDRESS_KINDS,
  EMPTY_ROWS,
  EMPTY_TOPOLOGY_IDS,
  SORT_COLLATOR,
  type Finding,
  type SectionViewState,
  type SectionViewUpdate,
} from '../types'
import { resetPreference, updatePreferences } from '../../../storage/preferencesStore'
import { useUserPreferences } from '../../../storage/useUserPreferences'

interface UseReportFiltersParams {
  data: SourcePreviewData
  sourceIdentity: string
  sections: ReturnType<typeof import('../presentation/sectionGrouping').reportSections>
  activeSection: string
  activeObjectSection: string
  subsectionRowsRaw: Finding[]
  pendingUserGroupTarget: { name: string; vdom: string } | null
  setSelectedRow: (row: Finding | null) => void
  scope: string
  setScope: (scope: string) => void
  subtypeChoices: Record<string, string>
}

export function useReportFilters({
  data,
  sourceIdentity,
  sections,
  activeSection,
  activeObjectSection,
  subsectionRowsRaw,
  pendingUserGroupTarget,
  setSelectedRow,
  scope,
  setScope,
  subtypeChoices,
}: UseReportFiltersParams) {
  const [views, setViews] = useState<Record<string, SectionViewState>>({})
  const [collapsedTopologyState, setCollapsedTopologyState] = useState<{ key: string; ids: Set<string> }>({ key: '', ids: new Set() })
  const [addressFilters, setAddressFilters] = useState<Record<string, string[]>>({})
  const userPreferences = useUserPreferences()

  const unifiedInterfaces = activeSection === 'Interfaces & Network' && activeObjectSection === 'interface_topology'
  const topologyStateKey = `${data.source_digest ?? ''}:${activeObjectSection}`
  const collapsedTopologyIds = collapsedTopologyState.key === topologyStateKey ? collapsedTopologyState.ids : EMPTY_TOPOLOGY_IDS

  const unifiedRows = useMemo(() => {
    const subsections = sections.find((item) => item.label === activeSection)?.subsections
    return interfaceTopologyRows(
      subsections?.find((item) => item.key === 'interfaces')?.rows ?? EMPTY_ROWS,
      subsections?.find((item) => item.key === 'interface_topology')?.rows ?? EMPTY_ROWS,
    )
  }, [sections, activeSection])

  const subsectionRows = unifiedInterfaces ? unifiedRows : subsectionRowsRaw
  const settingsView = isScopedSettingsSection(activeObjectSection, data.vendor)
  const subtypeTabs = useMemo(() => subtypeFilterTabs(activeObjectSection, subsectionRows, data.vendor), [activeObjectSection, subsectionRows, data.vendor])
  const activeSubtype = subtypeTabs.some((item) => item.id === subtypeChoices[activeObjectSection]) ? subtypeChoices[activeObjectSection] : 'all'
  const isAddressSection = activeObjectSection === 'addresses' || activeObjectSection === 'addresses_ipv6'
  const addressFilterKey = `${sourceIdentity}:${activeObjectSection}`
  const activeAddressKinds = addressFilters[addressFilterKey] ?? EMPTY_ADDRESS_KINDS

  const scopes = useMemo(() => {
    const rowsForScope = settingsView || activeSection === 'Diagnostics & Coverage'
      ? [subsectionRows]
      : sections.find(({ label }) => label === activeSection)?.subsections.map((item) => item.rows) ?? []
    const seen = new Set<string>()
    for (const sectionRows of rowsForScope) {
      for (const row of sectionRows) {
        const item = String(row.scope ?? row.vdom ?? '')
        if (item) seen.add(item)
      }
    }
    return [...seen].sort()
  }, [activeSection, sections, subsectionRows, settingsView])

  const view = views[activeObjectSection] ?? { search: '' }
  const search = view.search
  const deferredSearch = useDeferredValue(search)
  const searchCol = view.searchCol ?? '__all__'
  const sortCol = view.sortCol ?? null
  const sortAsc = view.sortAsc ?? true
  const effectiveScope = scopes.includes(scope) ? scope : ''
  const contextLabel = data.vendor !== 'checkpoint' ? '' :
    ['policies', 'nat'].includes(activeObjectSection) ? 'Policy package' :
    ['interfaces', 'interface_topology', 'routes', 'vtis', 'dhcp_servers'].includes(activeObjectSection) ? 'Gateway / member' : ''
  const contextIdentity = useCallback((row: Finding) => contextLabel === 'Policy package'
    ? { id: String(row.package_uid ?? row.package ?? ''), label: String(row.package ?? row.package_uid ?? '') }
    : { id: String(row.device_uid ?? row.gateway_uid ?? row.gateway_owner ?? row.device ?? row.gateway ?? ''), label: String(row.device ?? row.gateway_owner ?? row.gateway ?? row.device_uid ?? row.gateway_uid ?? '') }, [contextLabel])
  const contextOptions = useMemo(() => {
    if (!contextLabel) return []
    const options = new Map<string, string>()
    for (const row of subsectionRows) {
      if (effectiveScope && String(row.scope ?? row.vdom ?? '') !== effectiveScope) continue
      const { id, label } = contextIdentity(row)
      if (id) options.set(id, label)
    }
    return [...options].map(([id, label]) => ({ id, label })).sort((a, b) => a.label.localeCompare(b.label))
  }, [subsectionRows, effectiveScope, contextLabel, contextIdentity])
  const effectiveContext = contextOptions.some(option => option.id === view.checkpointContext) ? view.checkpointContext ?? '' : ''
  const allColumns = useMemo(() => rowColumns(subsectionRows, activeObjectSection, data.vendor), [subsectionRows, activeObjectSection, data.vendor])
  const preferredColumns = useMemo(() => defaultColumns(subsectionRows, activeObjectSection, data.vendor, allColumns), [subsectionRows, activeObjectSection, data.vendor, allColumns])
  const preferenceKey = `${data.vendor ?? ''}:${activeObjectSection}`
  const savedColumns = userPreferences.report_columns[preferenceKey]
  const columns = useMemo(
    () => restoreColumnSelection(savedColumns, allColumns, preferredColumns, activeObjectSection, data.vendor),
    [savedColumns, allColumns, preferredColumns, activeObjectSection, data.vendor],
  )

  function updateView(change: SectionViewUpdate) {
    if (Object.hasOwn(change, 'columns')) {
      if (change.columns === undefined) void resetPreference(`report_columns:${preferenceKey}`)
      else if (change.columns.length) void updatePreferences({ report_columns: { [preferenceKey]: [...change.columns, ...(savedColumns ?? []).filter(key => !allColumns.includes(key))] } })
    }
    const viewChange: Partial<SectionViewState> = {
      ...(Object.hasOwn(change, 'search') ? { search: change.search } : {}),
      ...(Object.hasOwn(change, 'searchCol') ? { searchCol: change.searchCol } : {}),
      ...(Object.hasOwn(change, 'checkpointContext') ? { checkpointContext: change.checkpointContext } : {}),
      ...(Object.hasOwn(change, 'sortCol') ? { sortCol: change.sortCol } : {}),
      ...(Object.hasOwn(change, 'sortAsc') ? { sortAsc: change.sortAsc } : {}),
    }
    if (Object.keys(viewChange).length) setViews((current) => ({ ...current, [activeObjectSection]: { ...view, ...viewChange } }))
    setSelectedRow(null)
  }
  function setSearch(value: string) { updateView({ search: value }) }
  function toggleSort(col: string) {
    if (sortCol === col) {
      setViews((current) => ({ ...current, [activeObjectSection]: { ...view, sortAsc: !sortAsc } }))
    } else {
      setViews((current) => ({ ...current, [activeObjectSection]: { ...view, sortCol: col, sortAsc: true } }))
    }
  }
  function changeScope(value: string) { setScope(value); setSelectedRow(null) }
  function resetObjectView(section: string) {
    setViews((current) => ({
      ...current, [section]: { ...current[section], search: '', searchCol: '__all__' },
    }))
    setAddressFilters((current) => ({ ...current, [`${sourceIdentity}:${section}`]: [] }))
  }

  function resetUserGroupView() {
    setViews((current) => ({
      ...current,
      user_groups: { ...current.user_groups, search: '', searchCol: '__all__', sortCol: null, sortAsc: true },
    }))
  }

  const filteredRows = useMemo(() => {
    // Settings have no inventory search, subtype or sort controls. A saved
    // inventory preference must not hide reported configuration properties.
    if (settingsView) {
      return subsectionRows.filter(row => {
        const rowScope = String(row.scope ?? row.vdom ?? '')
        // Unscoped/global settings remain visible; an unrelated inventory scope
        // is not carried into a configuration block without that scope.
        return !effectiveScope || !rowScope || rowScope === effectiveScope
      })
    }
    const query = deferredSearch.toLowerCase()
    const matchesSearch = (row: Finding) => {
      if (!query) return true
      if (searchCol && searchCol !== '__all__' && columns.includes(searchCol)) {
        if (isAddressSection && searchCol === 'address_kind') return addressKindLabel(row).toLowerCase().includes(query)
        return cellSummary(row[searchCol]).toLowerCase().includes(query) || String(row[searchCol] ?? '').toLowerCase().includes(query)
      }
      return (isAddressSection && addressKindLabel(row).toLowerCase().includes(query)) || reportSearchText(row).includes(query)
    }
    // Restore evaluation order before filtering, independently of visible columns.
    // User-selected column sorting remains a presentation-only override.
    const sourceRows = sortCol && columns.includes(sortCol)
      ? subsectionRows
      : defaultPolicyOrder(subsectionRows, activeObjectSection, data.vendor)
    let rows = sourceRows.filter((row) => {
      if (pendingUserGroupTarget && activeSection === 'Users & Auth' && activeObjectSection === 'user_groups'
        && row.name === pendingUserGroupTarget.name && row.vdom === pendingUserGroupTarget.vdom) return true
      if (effectiveScope && String(row.scope ?? row.vdom ?? '') !== effectiveScope) return false
      if (effectiveContext && contextIdentity(row).id !== effectiveContext) return false
      if (!unifiedInterfaces && activeObjectSection && row['Source section'] !== activeObjectSection) return false
      if (isAddressSection && activeAddressKinds.length && !activeAddressKinds.includes(rowSubtypeId(activeObjectSection, row, data.vendor))) return false
      if (!isAddressSection && !unifiedInterfaces && activeSubtype !== 'all' && rowSubtypeId(activeObjectSection, row, data.vendor) !== activeSubtype) return false
      return unifiedInterfaces || matchesSearch(row)
    })
    const sortKeys = new Map<Finding, { value: string; number: number; ip: ReturnType<typeof numericAddressKey> | null }>()
    const sortKey = (row: Finding) => {
      const cached = sortKeys.get(row)
      if (cached) return cached
      const raw = sortCol ? row[sortCol] : ''
      const value = sortCol === 'address_kind' && isAddressSection ? addressKindLabel(row)
        : sortCol === 'ip' && unifiedInterfaces ? String(row.ip ?? '')
        : sortCol === 'name' && unifiedInterfaces ? String(row.name ?? '')
        : raw == null ? '' : typeof raw === 'object' ? cellSummary(raw) : String(raw)
      const key = {
        value,
        number: value === '' ? Number.NaN : Number(value),
        ip: isAddressSection && (sortCol === 'normalized_value' || sortCol === 'value') ? numericAddressKey(value) : null,
      }
      sortKeys.set(row, key)
      return key
    }
    const compareRows = (left: Finding, right: Finding) => {
      const direction = sortAsc ? 1 : -1
      const a = sortKey(left)
      const b = sortKey(right)
      if (a.ip && b.ip) return (a.ip.version - b.ip.version || (a.ip.value < b.ip.value ? -1 : a.ip.value > b.ip.value ? 1 : 0)) * direction
      return !Number.isNaN(a.number) && !Number.isNaN(b.number)
        ? (a.number - b.number) * direction
        : SORT_COLLATOR.compare(a.value, b.value) * direction
    }
    if (unifiedInterfaces) {
      const matchingRows = rows.filter((row) => (activeSubtype === 'all' || rowSubtypeId(activeObjectSection, row, data.vendor) === activeSubtype) && matchesSearch(row))
      rows = interfaceTopologyViewRows(rows, matchingRows, {
        searching: Boolean(query),
        collapsedIds: collapsedTopologyIds,
        sortKey: sortCol && columns.includes(sortCol) ? sortCol : null,
        ascending: sortAsc,
      })
    } else if (sortCol && columns.includes(sortCol)) {
      rows.sort(compareRows)
    } else if (activeObjectSection === 'interfaces') {
      rows.sort(compareInterfaceNames)
    }
    return rows
  }, [subsectionRows, effectiveScope, effectiveContext, contextIdentity, activeObjectSection, activeSection, data.vendor, activeSubtype, activeAddressKinds, isAddressSection, deferredSearch, searchCol, sortCol, sortAsc, columns, unifiedInterfaces, pendingUserGroupTarget, collapsedTopologyIds, settingsView])

  function toggleTopology(id: string) {
    setCollapsedTopologyState((state) => {
      const current = state.key === topologyStateKey ? state.ids : EMPTY_TOPOLOGY_IDS
      const next = new Set(current)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return { key: topologyStateKey, ids: next }
    })
  }

  function setSelectedAddressKinds(kinds: string[]) {
    setAddressFilters((current) => ({ ...current, [addressFilterKey]: kinds }))
    setSelectedRow(null)
  }

  function clearFilters() {
    updateView({ search: '', searchCol: '__all__', sortCol: null, sortAsc: true, checkpointContext: '' })
    changeScope('')
    setAddressFilters((current) => ({ ...current, [addressFilterKey]: [] }))
  }

  return {
    unifiedInterfaces,
    unifiedRows,
    subsectionRows,
    collapsedTopologyIds,
    toggleTopology,
    subtypeTabs,
    activeSubtype,
    isAddressSection,
    activeAddressKinds,
    setSelectedAddressKinds,
    scopes,
    effectiveScope,
    contextLabel,
    contextOptions,
    effectiveContext,
    changeScope,
    search,
    searchCol,
    sortCol,
    sortAsc,
    allColumns,
    columns,
    updateView,
    setSearch,
    toggleSort,
    clearFilters,
    filteredRows,
    resetObjectView,
    resetUserGroupView,
  }
}
