import { interfaceTopologyRows } from './presentation/topology'
import { fmcCategoryMapping, shortLabels } from './securityProfiles/categories'
import { identityNavigation, identityTabLabels } from './identity/categories'
import { lazy, Suspense, useEffect, useMemo, useState } from 'react'
import { isQuickSearchTarget, matchesReportTarget } from './quickSearchNavigation'
import { downloadCsvRows, fieldLabel, reportCounts, sectionLegend, tableColumnLabel } from './presentation/columns'
import { reportExportName } from '../source/exportNames'
import { singletonTabLabel, isScopedSettingsSection } from './presentation/singleton'
import { SYSTEM_LOG_CATEGORIES, systemTabLabels } from './presentation/sectionGrouping'
import { RouteLookupPanel } from './RouteLookupPanel'
import { JUNIPER_SECTION_LABELS } from './schemas/juniper'
import { groupObjectTabs } from './objects/objectTypes'
import { LoadingState } from '../../components/common/LoadingState'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { Toast } from '../../components/common/Toast'
import { OverviewSection } from './components/OverviewSection'
import { SectionNavigation } from './components/SectionNavigation'
import { SectionContent } from './components/SectionContent'
import { fmcSettingsCategory, fmcSettingsTabId, settingsTabs, type SettingsTab } from './fmcSettingsPresentation'
import { useReportFilters } from './hooks/useReportFilters'
import { useDeferredSectionLoader, useReportSections } from './hooks/useReportSections'
import { useActiveSubsectionState, useReportSelection, useWorkspaceReportSync } from './hooks/useReportSelection'
import { asRecord, isInterfaceSection, safeValue } from './reportFormatting'
import { EMPTY_ROWS, type SourceReportProps } from './types'

const PmLookupPanel = lazy(() =>
  import('./PmLookupPanel').then((module) => ({ default: module.PmLookupPanel })),
)
const SecurityAuditPanel = lazy(() =>
  import('./SecurityAuditPanel').then((module) => ({ default: module.SecurityAuditPanel })),
)

const COMPACT_TAB_LABELS: Record<string, string> = {
  applications: 'Applications',
  custom_applications: 'Applications',
  application_groups: 'Application Groups',
  application_filters: 'Application Filters',
  interface_topology: 'Interfaces',
  router_bgp: 'BGP',
  router_ospf: 'OSPF',
  router_ospf6: 'OSPFv3',
  router_rip: 'RIP',
  vpn_inspector: 'VPN Inspector',
  vpn_phase2: 'Phase 2',
  ssl_vpn_settings: 'SSL VPN Settings',
  ssl_vpn_bookmarks: 'SSL VPN Bookmarks',
  ssl_vpn_portals: 'SSL VPN Portals',
  ssl_vpn_host_check_software: 'SSL VPN Host Checks',
  switch_8021x_policies: '802.1X Policies',
  switch_local_access_policies: 'Local Access',
  switch_lldp_profiles: 'LLDP Profiles',
  switch_qos_policies: 'QoS Policies',
  physical_switches: 'Switches',
  system_global: 'Global Settings',
  system_dns: 'DNS',
  system_ntp: 'NTP',
  ha_config: 'HA',
  ha_configs: 'HA',
  automation_stitches: 'Stitches',
}

export function SourceReport({
  data,
  activeSection: controlledActiveSection,
  onSectionChange,
  exportStatus,
  onDismissExportStatus,
  exportError,
  liveDeviceAccess = false,
  initialSection = 'Overview',
  allowMigration = false,
  onOpenPortableCli,
}: SourceReportProps) {
  const selection = useReportSelection({
    data,
    controlledActiveSection,
    onSectionChange,
    initialSection,
    allowMigration,
    onOpenPortableCli,
  })
  const {
    workspace,
    setWorkspaceMeta,
    showConvertSection,
    showPortableCliSection,
    activeSection,
    setInternalActiveSection,
    overviewTab,
    setOverviewTab,
    scope,
    setScope,
    subsectionChoices,
    setSubsectionChoices,
    setSubtypeChoices,
    selectedRow,
    setSelectedRow,
    pendingUserGroupTarget,
    setPendingUserGroupTarget,
    pendingObjectTarget,
    setPendingObjectTarget,
    setSourceSection,
    changeSection,
  } = selection

  const reportData = useReportSections(data, activeSection, overviewTab)
  const {
    sourceIdentity,
    deferred,
    sectionResults,
    setSectionState,
    sectionsData,
    sections,
    validationRows,
    retrySection,
    supportsSecurityAudit,
    supportsDiagnosticTools,
    supportsPmLookup,
    supportsJuniperRouteLookup,
    supportsJuniperConfigDiff,
    overviewData,
    overviewLoading,
    overviewError,
    retryOverview,
    auditData,
    auditLoading,
    auditError,
    matchingPmData,
    setPmState,
    matchingSslToIpsecData,
    setSslToIpsecState,
    activeLifecycle,
    setResolvedLifecycle,
  } = reportData
  const [fmcTabState, setFmcTabState] = useState<{ source: string; tab: SettingsTab } | null>(null)
  const [secondaryActionsHost, setSecondaryActionsHost] = useState<HTMLDivElement | null>(null)
  const fmcSettingsTab = fmcTabState?.source === sourceIdentity ? fmcTabState.tab : 'Settings'

  const subsectionState = useActiveSubsectionState({
    data,
    sections,
    activeSection,
    subsectionChoices,
    supportsDiagnosticTools,
    supportsJuniperRouteLookup,
    supportsSecurityAudit,
    validationRows,
  })
  const {
    effectiveSubsections,
    sourceSections,
    subsection,
    activeObjectSection,
  } = subsectionState

  const awaitingSection = Boolean(deferred?.[activeObjectSection]) && !Array.isArray(sectionResults[activeObjectSection])
  const activeSectionError = sectionResults[activeObjectSection]

  useDeferredSectionLoader({
    data,
    sourceIdentity,
    activeSection,
    activeObjectSection,
    sections,
    sectionResults,
    setSectionState,
  })

  const filters = useReportFilters({
    data,
    sourceIdentity,
    sections,
    activeSection,
    activeObjectSection,
    subsectionRowsRaw: subsection?.rows ?? EMPTY_ROWS,
    pendingUserGroupTarget,
    setSelectedRow,
    scope,
    setScope,
    subtypeChoices: selection.subtypeChoices,
  })

  const counts = useMemo(() => reportCounts(data), [data])
  const errorCount = counts.errors
  const warningCount = counts.warnings

  useWorkspaceReportSync({
    data,
    sourceIdentity,
    sections,
    deferred,
    activeSection,
    activeObjectSection,
    unifiedInterfaces: filters.unifiedInterfaces,
    counts,
    errorCount,
    warningCount,
    supportsSecurityAudit,
    supportsPmLookup,
    showConvertSection,
    showPortableCliSection,
    validationRowsLength: validationRows.length,
    auditData,
    matchingPmData,
    workspace,
    setWorkspaceMeta,
    onSectionChange,
    onOpenPortableCli,
    setInternalActiveSection,
    setSelectedRow,
    pendingObjectTarget,
    setPendingObjectTarget,
    setScope,
  })

  function navigateToUserGroup(name: string, vdom: string) {
    const targetRow = sections
      .find((section) => section.label === 'Users & Auth')?.subsections
      .find((item) => item.key === 'user_groups')?.rows
      .find((row) => row.name === name && row.vdom === vdom) ?? null
    changeSection('Users & Auth')
    setPendingUserGroupTarget({ name, vdom })
    setSourceSection('user_groups', 'Users & Auth')
    setSelectedRow(targetRow)
    setSubtypeChoices((current) => ({ ...current, user_groups: 'all' }))
    setScope(vdom)
    filters.resetUserGroupView()
  }

  const [routeSource, setRouteSource] = useState<string | null>(null)
  const routeAvailable = activeSection === 'Interfaces & Network' && Boolean(data.source_evidence) && (supportsDiagnosticTools || supportsJuniperRouteLookup)
  const routeOpen = routeAvailable && routeSource === sourceIdentity
  const [origin, setOrigin] = useState<{ source: string; section: string; id: string } | null>(null)
  function navigateToObject(objectId: string, section: string) {
    // The unified topology replaces the separate interface inventory tab.
    if (section === 'interfaces') {
      const network = sections.find(item => item.label === 'Interfaces & Network')
      const topology = network?.subsections.find(part => part.key === 'interface_topology')
      const inventory = network?.subsections.find(part => part.key === 'interfaces')
      const candidates = interfaceTopologyRows(inventory?.rows ?? [], topology?.rows ?? []).filter(row => matchesReportTarget(row, objectId, data.vendor))
      if (candidates.length > 1) return
      if (candidates.length === 1) {
        const target = candidates[0]
        setRouteSource(null)
        if (activeSection !== 'Interfaces & Network') changeSection('Interfaces & Network')
        filters.resetObjectView('interface_topology')
        setSubtypeChoices(current => ({ ...current, interface_topology: 'all' }))
        setSourceSection('interface_topology', 'Interfaces & Network')
        setSelectedRow(target)
        setScope(String(target.scope ?? target.vdom ?? ''))
        setPendingObjectTarget(null)
        return
      }
    }
    const owner = sections.find((item) => item.subsections.some((part) => part.key === section))
    if (!owner) return
    setRouteSource(null)
    const targets = owner.subsections
      .find((item) => item.key === section)?.rows
      .filter((row) => matchesReportTarget(row, objectId, data.vendor)) ?? []
    // Do not silently select the first of duplicate record identities.
    if (targets.length > 1) { setPendingObjectTarget(null); return }
    const target = targets[0]
    if (!target && !((deferred?.[section] ?? 0) > 0)) { setPendingObjectTarget(null); return }
    if (activeSection !== owner.label) changeSection(owner.label)
    filters.resetObjectView(section)
    setSubtypeChoices((current) => ({ ...current, [section]: 'all' }))
    setSourceSection(section, owner.label)
    if (target) {
      setSelectedRow(target)
      setScope(String(target.scope ?? target.vdom ?? ''))
      setPendingObjectTarget(null)
    } else {
      setPendingObjectTarget({ objectId, section, sourceIdentity })
    }
  }

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.addEventListener !== 'function') return
    const browserWindow = window
    const onTarget = (event: Event) => {
      const detail = (event as CustomEvent<{ source: unknown; target: unknown }>).detail
      if (data.vendor !== 'cisco_ftd' || detail?.source !== data.source_evidence || !isQuickSearchTarget(detail.target)) return
      navigateToObject(detail.target.id, detail.target.section)
    }
    browserWindow.addEventListener('fwmigrate:quick-search-target', onTarget)
    return () => browserWindow.removeEventListener('fwmigrate:quick-search-target', onTarget)
  })

  const subtypeTotalCount = filters.activeSubtype === 'all'
    ? filters.subsectionRows.length
    : (filters.subtypeTabs.find((item) => item.id === filters.activeSubtype)?.count ?? filters.subsectionRows.length)
  const subsectionCount = filters.search || filters.effectiveScope || filters.effectiveContext || filters.activeSubtype !== 'all' || filters.activeAddressKinds.length > 0
    ? `${filters.filteredRows.length} of ${subtypeTotalCount}`
    : filters.subsectionRows.length

  const identityMapping = identityNavigation(activeSection, data.vendor)
  const systemMapping = activeSection === 'System & Logs' ? SYSTEM_LOG_CATEGORIES : undefined
  const fmcMapping = fmcCategoryMapping(activeSection, data.vendor, data.source_evidence?.format)
  const categoryMapping = systemMapping ?? identityMapping ?? fmcMapping
  const categoryNamespace = systemMapping ? 'system' : fmcMapping ? `fmc:${activeSection}` : 'identity'
  const profileNavigation = (data.vendor === 'fortigate' || data.vendor === 'palo_alto') && activeSection === 'Security Profiles'
  const objectTabs = [
    ...sourceSections,
    ...(supportsDiagnosticTools && activeSection === 'Policies & NAT' ? ['policy_lookup'] : []),
    ...(supportsSecurityAudit && data.vendor === 'fortigate' && activeSection === 'VPN' ? ['ssl_to_ipsec'] : []),
    ...(activeSection === 'Diagnostics & Coverage' && (validationRows.length > 0 || data.sections?._diagnostic_references_in_findings) ? ['config_warnings'] : []),
  ]
  const subsectionLabel = (key: string) => (
    key === 'vpn_inspector'
      ? 'VPN Inspector'
      : key === 'policy_lookup'
        ? 'Policy Lookup'
        : key === 'route_lookup'
          ? 'Route Lookup'
          : key === 'ssl_to_ipsec'
            ? 'SSL-to-IPSec Assistant'
            : key === 'config_warnings'
              ? 'Config Findings'
              : fieldLabel(key)
  )
  const tabRawCount = (item: string): number | null => {
    if (item === 'object_analysis' || item === 'policy_lookup' || item === 'route_lookup' || item === 'ssl_to_ipsec') return null
    if (item === 'config_warnings') return validationRows.length
    if (item === 'sdwan') {
      const sdwanRows = effectiveSubsections.find((section) => section.key === 'sdwan')?.rows ?? EMPTY_ROWS
      return sdwanRows.reduce((sum, entry) => sum + (Array.isArray(entry.services) ? entry.services.length : 0), 0) || (sdwanRows.length ? null : 0)
    }
    if (item === 'interface_topology' && activeSection === 'Interfaces & Network') {
      const rawNetwork = sections.find((section) => section.label === 'Interfaces & Network')?.subsections ?? []
      const ifaceSection = rawNetwork.find((section) => section.key === 'interfaces')
      return ifaceSection ? ifaceSection.count : null
    }
    return effectiveSubsections.find((section) => section.key === item)?.count ?? 0
  }
  const visibleObjectTabs = activeSection === 'Objects' ? groupObjectTabs(objectTabs, data.vendor) : objectTabs
  const hasFmcSettingsTabs = data.vendor === 'cisco_ftd' && activeSection === 'System & Logs' && visibleObjectTabs.includes('fmc_system_configuration')
  const isSingletonGrid = isScopedSettingsSection(activeObjectSection, data.vendor)
  const navSingletonActions = isSingletonGrid && !awaitingSection && activeObjectSection !== 'fmc_system_configuration' && filters.subtypeTabs.length === 0 && !filters.isAddressSection && visibleObjectTabs.length > 0 ? (
    <>
      {filters.scopes.length > 1 && (
        <label className="report-scope-filter">Scope <select aria-label="Filter settings scope" value={filters.effectiveScope} onChange={event => filters.changeScope(event.target.value)}>
          <option value="">All scopes</option>
          {filters.scopes.map(item => <option key={item} value={item}>{item}</option>)}
        </select></label>
      )}
      <button type="button" className="secondary-button button-compact fw-csv-btn" disabled={!filters.filteredRows.length}
        title="Export settings for the selected scope to CSV" onClick={() => {
          const rows = filters.filteredRows.map(row => asRecord(safeValue(row)))
          const keys = [...new Set(rows.flatMap(row => Object.keys(row)))].filter(key => key !== 'Source section')
          downloadCsvRows(keys, rows, reportExportName(data.source_evidence?.source_name, data.vendor, activeObjectSection, 'csv'),
            key => tableColumnLabel(key, activeObjectSection, data.vendor), activeObjectSection)
        }}>CSV</button>
    </>
  ) : undefined
  const tabLabel = (item: string) => {
    if (item === 'policy_lookup') return 'Policy Lookup'
    if (item === 'route_lookup') return 'Route Lookup'
    if (item === 'ssl_to_ipsec') return 'SSL-to-IPSec Assistant'
    if (item === 'config_warnings') return `Config Findings (${validationRows.length.toLocaleString()})`
    if (item === 'sdwan') { const count = tabRawCount(item); return count == null ? 'SD-WAN' : `SD-WAN (${count})` }
    if (item === 'interface_topology' && activeSection === 'Interfaces & Network') { const count = tabRawCount(item); return count == null ? 'Interfaces' : `Interfaces (${count})` }
    const count = activeObjectSection === item && (!deferred?.[item] || Array.isArray(sectionResults[item])) ? subsectionCount : (tabRawCount(item) ?? 0)
    const compactSingletonLabel = isScopedSettingsSection(item, data.vendor) ? singletonTabLabel(item, 1) : undefined
    if (compactSingletonLabel) return systemMapping ? (systemTabLabels[item] ?? compactSingletonLabel) : compactSingletonLabel
    const label = (systemMapping && systemTabLabels[item]) || (data.vendor === 'juniper_srx' && JUNIPER_SECTION_LABELS[item]) || (identityMapping && identityTabLabels[item]) || COMPACT_TAB_LABELS[item] || shortLabels[item] || subsectionLabel(item)
    const vendorLabel = item === 'policies'
      ? ({ palo_alto: 'Security Policies', cisco_asa: 'ACL Rules', cisco_ftd: 'Access Control Rules', juniper_srx: 'Security Policies' } as Record<string, string>)[data.vendor ?? '']
      : item === 'nat' ? (data.vendor === 'fortigate' ? 'Source NAT' : 'NAT Rules')
        : item === 'routes' && data.vendor !== 'cisco_ftd' ? 'Static Routes'
          : item === 'vpn_tunnels' && data.vendor === 'fortigate' ? 'Phase 1'
            : item === 'schedules' && data.vendor === 'cisco_asa' ? 'Time Ranges' : undefined
    return `${vendorLabel ?? label} (${count})`
  }

  const pendingTargetIndex = pendingUserGroupTarget && activeSection === 'Users & Auth' && activeObjectSection === 'user_groups'
    ? filters.filteredRows.findIndex((row) => row.name === pendingUserGroupTarget.name && row.vdom === pendingUserGroupTarget.vdom)
    : -1
  const unifiedSelection = filters.unifiedInterfaces && selectedRow
    ? filters.subsectionRows.find(row => row === selectedRow || (typeof selectedRow.topology_id === 'string' && row.topology_id === selectedRow.topology_id))
    : undefined
  const effectiveSelection = unifiedSelection ?? selectedRow
  const selectedIndex = pendingTargetIndex >= 0 ? pendingTargetIndex : effectiveSelection ? filters.filteredRows.indexOf(effectiveSelection) : -1
  const currentSelected = selectedIndex >= 0 ? effectiveSelection : unifiedSelection ?? null

  const selectedGroupTarget = currentSelected
    && data.vendor === 'fortigate'
    && activeObjectSection === 'administrators'
    && currentSelected.remote_group_status === 'resolved'
    && typeof currentSelected.remote_group_resolved_name === 'string'
    && typeof currentSelected.remote_group_resolved_vdom === 'string'
    ? {
      name: currentSelected.remote_group_resolved_name,
      vdom: currentSelected.remote_group_resolved_vdom,
      rows: [{ name: currentSelected.remote_group_resolved_name, vdom: currentSelected.remote_group_resolved_vdom }],
    }
    : null

  const exposureWarnings = useMemo(() => validationRows.filter((row) => row.domain === 'interface' && row.field === 'allowaccess'), [validationRows])
  const legendItems = useMemo(() => sectionLegend(activeObjectSection, filters.subsectionRows), [activeObjectSection, filters.subsectionRows])
  const interfaceLegend = isInterfaceSection(activeObjectSection) && legendItems.length > 0 ? <div className="fw-legend interface-inventory-legend" aria-label="Interface colour legend">
    {legendItems.map(item => <span key={item.label} className={`fw-legend-item fw-legend-${item.variant}`}><span className="fw-legend-swatch" aria-hidden="true" />{item.label}</span>)}
  </div> : undefined
  return <section className="source-report" aria-labelledby="report-title">
    <h2 id="report-title" className="visually-hidden">Source inventory</h2>
    {exportError && <ErrorBanner message={exportError} />}
    {exportStatus && <Toast message={exportStatus} onDismiss={onDismissExportStatus} />}
    <div role="tabpanel" id={`report-panel-${encodeURIComponent(activeSection)}`} aria-label={activeSection} tabIndex={0}>
      {activeSection === 'Overview' ? (
        <OverviewSection
          data={data}
          sectionsData={sectionsData}
          sections={sections}
          overviewTab={overviewTab}
          setOverviewTab={setOverviewTab}
          supportsDiagnosticTools={supportsDiagnosticTools}
          supportsJuniperConfigDiff={supportsJuniperConfigDiff}
          overviewData={overviewData}
          overviewLoading={overviewLoading}
          overviewError={overviewError}
          onRetryOverview={retryOverview}
          auditData={auditData}
          auditError={auditError}
          activeLifecycle={activeLifecycle}
          onLifecycleResolved={setResolvedLifecycle}
          liveDeviceAccess={liveDeviceAccess}
          exposureWarnings={exposureWarnings}
          errorCount={errorCount}
          warningCount={warningCount}
          changeSection={changeSection}
          setSourceSection={setSourceSection}
        />
      ) : activeSection === 'Security Audit' ? (
        <div key="Security Audit" className="fw-panel-enter">
          {supportsSecurityAudit && data.source_evidence ? (
            <Suspense fallback={<LoadingState label="Loading security audit…" />}>
              <SecurityAuditPanel
                vendor={data.vendor ?? ''}
                sourceEvidence={data.source_evidence}
                liveDeviceAccess={liveDeviceAccess}
                initialAudit={auditData}
                managedExternally
                externalLoading={auditLoading}
                externalError={auditError}
              />
            </Suspense>
          ) : null}
        </div>
      ) : activeSection === 'PM Lookup' && supportsPmLookup && data.source_evidence ? (
        <div key="PM Lookup" className="fw-panel-enter">
          <Suspense fallback={<LoadingState label="Loading lookup…" />}>
            <PmLookupPanel
              vendor={data.vendor ?? ''}
              sourceEvidence={data.source_evidence}
              initialData={matchingPmData}
              onLoaded={(res) => {
                if (data.vendor && data.source_evidence) {
                  setPmState({ vendor: data.vendor, sourceEvidence: data.source_evidence, data: res })
                }
              }}
            />
          </Suspense>
        </div>
      ) : (
        <>
          <div className="report-inventory-host">
          {!routeOpen && <SectionNavigation
            categoryMapping={categoryMapping}
            hideCategoryCounts={Boolean(systemMapping || fmcMapping)}
            categoryChoices={categoryMapping
              ? Object.fromEntries([...Object.keys(categoryMapping), 'Other'].map(label => [label, subsectionChoices[`${categoryNamespace}:${data.vendor}:${label}`]]))
              : profileNavigation ? subsectionChoices : undefined}
            visibleObjectTabs={visibleObjectTabs}
            activeObjectSection={activeObjectSection}
            tabRawCount={tabRawCount}
            tabLabel={tabLabel}
            fmcSettingsTab={hasFmcSettingsTabs ? fmcSettingsTab : undefined}
              onFmcSettingsTabChange={hasFmcSettingsTabs ? tab => {
                setFmcTabState({ source: sourceIdentity, tab })
                setSubsectionChoices(current => ({ ...current,
                  [`system:${data.vendor}:${fmcSettingsCategory[tab]}`]: fmcSettingsTabId(tab),
                }))
              } : undefined}
            onSelectSubsection={(item) => { setRouteSource(null); setSourceSection(item) }}
            secondaryActions={navSingletonActions}
            secondaryActionsRef={activeObjectSection === 'fmc_system_configuration' ? setSecondaryActionsHost : undefined}
          />}
          {!routeOpen && objectTabs.flatMap(item => hasFmcSettingsTabs && item === 'fmc_system_configuration'
            ? settingsTabs.map(fmcSettingsTabId).filter(id => activeObjectSection !== item || id !== fmcSettingsTabId(fmcSettingsTab))
            : item !== activeObjectSection ? [item] : []).map(item => <div key={item} hidden role="tabpanel" id={`subsection-panel-${encodeURIComponent(item)}`} aria-labelledby={`subsection-tab-${encodeURIComponent(item)}`} />)}
          <div className="report-inventory-body" hidden={routeOpen}>
          <SectionContent
            interfaceLegend={interfaceLegend}
            onOpenRouteLookup={routeAvailable ? () => { setSelectedRow(null); setRouteSource(sourceIdentity) } : undefined}
            data={data}
            activeSection={activeSection}
            activeObjectSection={activeObjectSection}
            fmcSettingsTab={hasFmcSettingsTabs ? fmcSettingsTab : undefined}
            sectionsData={sectionsData}
            supportsDiagnosticTools={supportsDiagnosticTools}
            supportsJuniperRouteLookup={supportsJuniperRouteLookup}
            supportsSecurityAudit={supportsSecurityAudit}
            matchingSslToIpsecData={matchingSslToIpsecData}
            onSslToIpsecLoaded={(vdomKey, res) => {
              if (data.vendor && data.source_evidence) {
                const sourceEvidence = data.source_evidence
                const vendor = data.vendor
                setSslToIpsecState((current) => ({
                  vendor,
                  sourceEvidence,
                  byVdom: {
                    ...(current && current.vendor === vendor && current.sourceEvidence === sourceEvidence ? current.byVdom : {}),
                    [vdomKey]: res,
                  },
                }))
              }
            }}
            awaitingSection={awaitingSection}
            activeSectionError={activeSectionError}
            onRetrySection={() => retrySection(activeObjectSection)}
            setSourceSection={setSourceSection}
            scopes={filters.scopes}
            effectiveScope={filters.effectiveScope}
            contextLabel={filters.contextLabel}
            contextOptions={filters.contextOptions}
            effectiveContext={filters.effectiveContext}
            scope={scope}
            onScopeChange={filters.changeScope}
            subsectionRows={filters.subsectionRows}
            filteredRows={filters.filteredRows}
            isAddressSection={filters.isAddressSection}
            activeAddressKinds={filters.activeAddressKinds}
            onSelectedKindsChange={filters.setSelectedAddressKinds}
            onReturn={origin?.source === sourceIdentity && origin.id !== currentSelected?.object_id ? () => {
              setOrigin(null)
              navigateToObject(origin.id, origin.section)
            } : undefined}
            onNavigateObject={(id, section) => {
              if ((currentSelected?.usage_status || currentSelected?.identity_reference_coverage) && typeof currentSelected.object_id === 'string') {
                setOrigin({ source: sourceIdentity, section: activeObjectSection, id: currentSelected.object_id })
              }
              navigateToObject(id, section)
            }}
            subtypeTabs={filters.subtypeTabs}
            activeSubtype={filters.activeSubtype}
            onSelectSubtype={(id) => {
              setSubtypeChoices((current) => ({ ...current, [activeObjectSection]: id }))
              setSelectedRow(null)
            }}
            isSingletonGrid={isSingletonGrid}
            hideSingletonActions={Boolean(navSingletonActions)}
            secondaryActionsHost={activeObjectSection === 'fmc_system_configuration' ? secondaryActionsHost : null}
            unifiedInterfaces={filters.unifiedInterfaces}
            search={filters.search}
            onSearchChange={filters.setSearch}
            searchCol={filters.searchCol}
            columns={filters.columns}
            allColumns={filters.allColumns}
            sortCol={filters.sortCol}
            sortAsc={filters.sortAsc}
            onSort={filters.toggleSort}
            onUpdateView={filters.updateView}
            onClearFilters={filters.clearFilters}
            collapsedTopologyIds={filters.collapsedTopologyIds}
            onToggleTopology={filters.toggleTopology}
            currentSelected={currentSelected}
            selectedIndex={selectedIndex}
            selectedGroupTarget={selectedGroupTarget}
            onNavigateUserGroup={navigateToUserGroup}
            onSelectRow={(row) => { setOrigin(null); setPendingUserGroupTarget(null); setSelectedRow(row) }}
            onClearSelection={() => { setOrigin(null); setPendingUserGroupTarget(null); setPendingObjectTarget(null); setSelectedRow(null) }}
          />
          </div>
          {routeOpen && data.source_evidence && <RouteLookupPanel key={sourceIdentity} vendor={data.vendor ?? ''} sourceEvidence={data.source_evidence} sections={sectionsData} onClose={() => setRouteSource(null)} />}
          </div>
        </>
      )}
    </div>
  </section>
}

import './SourceReport.css'
import './Overview.css'
import './VpnInspectorView.css'
import './SingletonPropertyGrid.css'
import './WhereUsedPanel.css'
import './simulatorsAndDiff.css'
import './SslToIpsecPanel.css'
