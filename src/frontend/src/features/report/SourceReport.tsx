import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import type { LifecycleCardData, PmChecklistResponse, SecurityAuditResponse, SourcePreviewData, SslToIpsecResponse } from '../source/types'
import { fetchPreviewSection, fetchSecurityAudit, getEvidenceIdentity } from '../source/sourceApi'
import { activeSubsection, applianceHeroInfo, asRecord, asRows, downloadCsvRows, extendedSystemOverviewItems, FORTIGATE_CORE_WIFI_SWITCH_TABS, haOverviewInfo, interfaceTopologyRows, interfaceTopologyViewRows, isLifecycleCardData, reportCounts, reportSections, reportSectionRowCount, reportSearchText, rowColumns, rowSubtypeId, safeValue, sectionLegend, subtypeFilterTabs, defaultColumns, cellSummary, fieldLabel, topologyRowIdentity } from './reportPresentation'
import { ConfigDiffPanel } from './ConfigDiffPanel'
import { LifecycleCard } from './LifecycleCard'
import { PacketTracePanel } from './PacketTracePanel'
import { PmLookupPanel } from './PmLookupPanel'
import { PolicyLookupPanel } from './PolicyLookupPanel'
import { ReportDetails } from './ReportDetails'
import { RouteLookupPanel } from './RouteLookupPanel'
import { PublicExposureCard, SecurityAuditPanel } from './SecurityAuditPanel'
import { SingletonPropertyGrid } from './SingletonPropertyGrid'
import { SourceRowsTable } from './SourceRowsTable'
import { ObjectFilterBar } from './objects/ObjectFilterBar'
import { ObjectAnalysisPanel } from './objects/ObjectAnalysisPanel'
import { groupObjectTabs, numericAddressKey } from './objects/objectTypes'
import { SslToIpsecPanel } from './SslToIpsecPanel'
import { SdwanView } from './SdwanView'
import { ValidationReport } from './ValidationFindingsView'
import { VpnInspectorView } from './VpnInspectorView'
import { UnifiedMigrationWorkflow } from '../migration/UnifiedMigrationWorkflow'
import { tabKeyboard } from '../../components/common/tabKeyboard'
import { ErrorBanner } from '../../components/common/ErrorBanner'
import { LoadingState } from '../../components/common/LoadingState'
import { Toast } from '../../components/common/Toast'
import { useWorkspaceOptional } from '../../context/useWorkspace'

type Finding = Record<string, unknown>
const EMPTY_ROWS: Finding[] = []
const EMPTY_TOPOLOGY_IDS = new Set<string>()
const FETCHABLE_DEFERRED_SECTIONS = new Set(['addresses', 'source_inventory'])
const isDeferredVendor = (vendor: string | undefined): vendor is 'fortigate' | 'palo_alto' | 'juniper_srx' | 'cisco_asa' =>
  vendor === 'fortigate' || vendor === 'palo_alto' || vendor === 'juniper_srx' || vendor === 'cisco_asa'
const canFetchDeferredSection = (vendor: string | undefined, key: string) => FETCHABLE_DEFERRED_SECTIONS.has(key)
  || (vendor === 'juniper_srx' && (key === 'address_groups' || key === 'policies'
    || key === 'effective_objects' || key === 'inheritance' || key === 'group_inheritance'
    || key === 'detailed_provenance'))
type OverviewMetric = { label: string; value: number | null; section?: string; objectSection?: string; tone?: string }
const SORT_COLLATOR = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })

type SectionViewState = {
  search: string
  searchCol?: string
  sortCol?: string | null
  sortAsc?: boolean
  columns?: string[]
}

const VENDOR_DISPLAY_NAMES: Record<string, string> = {
  fortigate: 'FortiGate FortiOS',
  palo_alto: 'Palo Alto PAN-OS',
  cisco_asa: 'Cisco ASA',
  cisco_ftd: 'Cisco FTD / FMC',
  juniper_srx: 'Juniper SRX Junos',
  checkpoint: 'Check Point',
}
const EMPTY_ADDRESS_KINDS: string[] = []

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
}: {
  data: SourcePreviewData
  activeSection?: string
  onSectionChange?: (section: string) => void
  excelProfile?: 'fast' | 'full'
  onExcelProfileChange?: (value: 'fast' | 'full') => void
  exporting?: boolean
  exportStatus: string
  onDismissExportStatus?: () => void
  exportError?: string | null
  onExport?: () => void
  liveDeviceAccess?: boolean
  initialSection?: string
  allowMigration?: boolean
  onOpenPortableCli?: () => void
}) {
  const workspace = useWorkspaceOptional()
  const setWorkspaceMeta = workspace?.setWorkspaceMeta
  const sourceIdentity = getEvidenceIdentity(data.source_evidence, data.source_digest)
  const sourceRequest = useRef({ evidence: data.source_evidence, vendor: data.vendor })
  const [sectionState, setSectionState] = useState<{ sourceIdentity?: string; vendor?: string; results: Record<string, Finding[] | string> }>({ results: {} })
  const sectionRequests = useRef(new Map<string, AbortController>())
  const prioritySection = useRef<string | null>(null)
  useEffect(() => {
    sourceRequest.current = { evidence: data.source_evidence, vendor: data.vendor }
  }, [data.source_evidence, data.source_digest, data.vendor])
  const sectionResults = useMemo(
    () => sectionState.sourceIdentity === sourceIdentity && sectionState.vendor === data.vendor
      ? sectionState.results : {},
    [sectionState, sourceIdentity, data.vendor],
  )
  const deferred = data.deferred_sections
  const sectionsData = useMemo(() => {
    const merged = { ...asRecord(data.sections) }
    for (const [key, result] of Object.entries(sectionResults)) {
      if (Array.isArray(result)) merged[key] = result
    }
    return merged
  }, [data.sections, sectionResults])
  const sections = useMemo(() => reportSections(sectionsData), [sectionsData])
  const summary = asRecord(data.summary)
  const supportsSecurityAudit = (data.vendor === 'fortigate' || data.vendor === 'palo_alto' || data.vendor === 'cisco_asa' || data.vendor === 'juniper_srx') && Boolean(data.source_evidence)
  const supportsDiagnosticTools = (data.vendor === 'fortigate' || data.vendor === 'palo_alto' || data.vendor === 'cisco_asa') && Boolean(data.source_evidence)
  const supportsPmLookup = supportsDiagnosticTools || (data.vendor === 'juniper_srx' && Boolean(data.source_evidence))
  const supportsJuniperRouteLookup = data.vendor === 'juniper_srx' && Boolean(data.source_evidence)
  const supportsJuniperConfigDiff = data.vendor === 'juniper_srx' && Boolean(data.source_evidence)
  const supportsUnifiedMigration = Boolean(
    data.source_evidence && (data.vendor === 'fortigate' || data.vendor === 'palo_alto' || data.vendor === 'cisco_asa'),
  )
  const showConvertSection = allowMigration && supportsUnifiedMigration
  const showPortableCliSection = Boolean(onOpenPortableCli && data.vendor === 'fortigate' && data.source_evidence)
  const [internalActiveSection, setInternalActiveSection] = useState(() => (
    initialSection === 'Convert / Migrate' && showConvertSection ? 'Convert / Migrate' : 'Overview'
  ))
  const activeSection = controlledActiveSection ?? internalActiveSection
  const [overviewTab, setOverviewTab] = useState<'summary' | 'packet_trace' | 'config_diff'>('summary')
  const auditRequest = useRef<AbortController | null>(null)
  const [auditState, setAuditState] = useState<{
    vendor: string
    sourceEvidence: NonNullable<SourcePreviewData['source_evidence']>
    digest?: string
    data: SecurityAuditResponse | null
    error: string | null
  } | null>(null)
  const [pmState, setPmState] = useState<{
    vendor: string
    sourceEvidence: NonNullable<SourcePreviewData['source_evidence']>
    data: PmChecklistResponse
  } | null>(null)
  const [sslToIpsecState, setSslToIpsecState] = useState<{
    vendor: string
    sourceEvidence: NonNullable<SourcePreviewData['source_evidence']>
    byVdom: Record<string, SslToIpsecResponse>
  } | null>(null)
  const [resolvedLifecycle, setResolvedLifecycle] = useState<LifecycleCardData | null>(null)
  const [views, setViews] = useState<Record<string, SectionViewState>>({})
  const [collapsedTopologyState, setCollapsedTopologyState] = useState<{ key: string; ids: Set<string> }>({ key: '', ids: new Set() })
  const [scope, setScope] = useState('')
  const [subsectionChoices, setSubsectionChoices] = useState<Record<string, string>>({})
  const [subtypeChoices, setSubtypeChoices] = useState<Record<string, string>>({})
  const [addressFilters, setAddressFilters] = useState<Record<string, string[]>>({})
  const [showEmptyTabs, setShowEmptyTabs] = useState<Record<string, boolean>>({})
  const [wrapRows, setWrapRows] = useState(false)
  const [selectedRow, setSelectedRow] = useState<Finding | null>(null)
  const [pendingUserGroupTarget, setPendingUserGroupTarget] = useState<{ name: string; vdom: string } | null>(null)
  const [pendingObjectTarget, setPendingObjectTarget] = useState<{ objectId: string; section: string; sourceIdentity: string } | null>(null)
  const validationRows = useMemo(() => asRows(sectionsData.validation), [sectionsData.validation])
  const counts = useMemo(() => reportCounts(data), [data])
  const errorCount = counts.errors
  const warningCount = counts.warnings
  const overviewMetrics: OverviewMetric[] = []
  overviewMetrics.push({ label: 'Policies', value: counts.policies, section: 'Policies & NAT', objectSection: 'policies' })
  overviewMetrics.push({ label: 'Objects', value: counts.objects, section: 'Objects', objectSection: 'addresses' })
  overviewMetrics.push({ label: 'Interfaces', value: counts.interfaces, section: 'Interfaces & Network', objectSection: 'interface_topology' })
  const schedulesGroup = sections.find((item) => item.label === 'Objects')?.subsections.find((s) => s.key === 'schedules')
  overviewMetrics.push({ label: 'Schedules', value: schedulesGroup ? schedulesGroup.rows.length : null, section: 'Objects', objectSection: 'schedules' })
  const natGroup = sections.find((item) => item.label === 'Policies & NAT')?.subsections.find((s) => s.key === 'nat')
  overviewMetrics.push({ label: 'NAT', value: natGroup ? natGroup.rows.length : null, section: 'Policies & NAT', objectSection: 'nat' })
  const routesGroup = sections.find((item) => item.label === 'Interfaces & Network')?.subsections.find((s) => s.key === 'routes')
  overviewMetrics.push({ label: 'Routes', value: routesGroup ? routesGroup.rows.length : null, section: 'Interfaces & Network', objectSection: 'routes' })
  const vpnGroup = sections.find((item) => item.label === 'VPN')
  overviewMetrics.push({ label: 'VPN', value: reportSectionRowCount(vpnGroup), section: 'VPN' })
  const unresolved = Array.isArray(sectionsData.unresolved_references) ? sectionsData.unresolved_references.length : null
  const unsupportedCount = summary.unsupported_count != null || summary.source_only_count != null
    ? Number(summary.unsupported_count ?? summary.source_only_count ?? 0)
    : null
  if (sectionsData.unresolved_references) {
    overviewMetrics.push({ label: 'Unresolved Refs', value: unresolved, section: 'Diagnostics & Coverage', objectSection: 'unresolved_references', tone: unresolved ? 'warning' : undefined })
  } else if (unsupportedCount !== null) {
    overviewMetrics.push({ label: 'Unsupported', value: unsupportedCount, section: 'Diagnostics & Coverage', objectSection: 'extraction_coverage' })
  } else {
    overviewMetrics.push({ label: 'Unresolved Refs', value: null })
  }
  const active = sections.find(({ label: sectionLabel }) => sectionLabel === activeSection)
  const isFortiGateWifiSwitch = data.vendor === 'fortigate' && activeSection === 'WiFi & Switch'
  const isFortiGateNetwork = data.vendor === 'fortigate' && activeSection === 'Interfaces & Network'
  const effectiveSubsections = useMemo(() => {
    const rawSubsections = active?.subsections ?? []
    if (isFortiGateWifiSwitch) {
      const byKey = new Map(rawSubsections.map((item) => [item.key, item]))
      const core = FORTIGATE_CORE_WIFI_SWITCH_TABS.map((key) => byKey.get(key) ?? { key, rows: EMPTY_ROWS })
      const coreSet = new Set<string>(FORTIGATE_CORE_WIFI_SWITCH_TABS)
      const extras = rawSubsections.filter((item) => !coreSet.has(item.key) && item.rows.length > 0)
      return [...core, ...extras]
    }
    if (isFortiGateNetwork && !rawSubsections.some((item) => item.key === 'sdwan')) {
      const next = [...rawSubsections]
      const topoIndex = next.findIndex((item) => item.key === 'interface_topology')
      const ifaceIndex = next.findIndex((item) => item.key === 'interfaces')
      const insertAt = topoIndex >= 0 ? topoIndex + 1 : ifaceIndex >= 0 ? ifaceIndex + 1 : 0
      next.splice(insertAt, 0, { key: 'sdwan', rows: EMPTY_ROWS })
      return next
    }
    return rawSubsections
  }, [active, isFortiGateWifiSwitch, isFortiGateNetwork])
  const sourceSections = effectiveSubsections.map((item) => item.key)
  const defaultNetworkChoice = activeSection === 'Interfaces & Network' && !subsectionChoices[activeSection] && sourceSections.includes('interface_topology')
    ? 'interface_topology'
    : (subsectionChoices[activeSection] ?? '')
  const subsection = useMemo(() => activeSubsection(
    effectiveSubsections,
    defaultNetworkChoice || effectiveSubsections.find((item) => item.rows.length || deferred?.[item.key])?.key || '',
  ), [effectiveSubsections, defaultNetworkChoice, deferred])
  const virtualToolTab =
    supportsDiagnosticTools && activeSection === 'Policies & NAT' && subsectionChoices[activeSection] === 'policy_lookup'
      ? 'policy_lookup'
      : (supportsDiagnosticTools || supportsJuniperRouteLookup) && activeSection === 'Interfaces & Network' && subsectionChoices[activeSection] === 'route_lookup'
        ? 'route_lookup'
        : supportsSecurityAudit && data.vendor === 'fortigate' && activeSection === 'VPN' && subsectionChoices[activeSection] === 'ssl_to_ipsec'
          ? 'ssl_to_ipsec'
          : activeSection === 'Diagnostics & Coverage' && (
            subsectionChoices[activeSection] === 'config_warnings'
            || (!subsectionChoices[activeSection] && !subsection && validationRows.length > 0)
          )
            ? 'config_warnings'
            : ''
  const activeObjectSection = virtualToolTab || (subsection?.key ?? '')
  const awaitingSection = Boolean(deferred?.[activeObjectSection]) && !Array.isArray(sectionResults[activeObjectSection])
  const activeSectionError = sectionResults[activeObjectSection]
  useEffect(() => {
    const requests = sectionRequests.current
    for (const controller of requests.values()) controller.abort()
    requests.clear()
    prioritySection.current = null
    return () => {
      for (const controller of requests.values()) controller.abort()
      requests.clear()
    }
  }, [sourceIdentity, data.vendor])
  useEffect(() => {
    if (!deferred || !sourceRequest.current.evidence || !isDeferredVendor(data.vendor)) return
    const start = (key: string, priority: boolean) => {
      if (!canFetchDeferredSection(data.vendor, key) || sectionRequests.current.has(key) || sectionResults[key] !== undefined) return
      const { evidence, vendor } = sourceRequest.current
      if (!evidence || !isDeferredVendor(vendor)) return
      const controller = new AbortController()
      sectionRequests.current.set(key, controller)
      if (priority) prioritySection.current = key
      void fetchPreviewSection(vendor, evidence, key, { signal: controller.signal }).then(
        ({ rows }) => {
          if (!controller.signal.aborted) setSectionState((current) => current.sourceIdentity === sourceIdentity && current.vendor === vendor
            ? { ...current, results: { ...current.results, [key]: rows } }
            : { sourceIdentity, vendor, results: { [key]: rows } })
        },
        (error: unknown) => {
          if (!controller.signal.aborted) setSectionState((current) => current.sourceIdentity === sourceIdentity && current.vendor === vendor
            ? { ...current, results: { ...current.results, [key]: error instanceof Error ? error.message : 'Could not load report rows' } }
            : { sourceIdentity, vendor, results: { [key]: error instanceof Error ? error.message : 'Could not load report rows' } })
        },
      ).finally(() => {
        if (sectionRequests.current.get(key) === controller) sectionRequests.current.delete(key)
        if (prioritySection.current === key) prioritySection.current = null
      })
    }
    if (prioritySection.current && prioritySection.current !== activeObjectSection) {
      sectionRequests.current.get(prioritySection.current)?.abort()
      sectionRequests.current.delete(prioritySection.current)
      prioritySection.current = null
    }
    if (canFetchDeferredSection(data.vendor, activeObjectSection) && deferred[activeObjectSection] > 0 && sectionResults[activeObjectSection] === undefined) start(activeObjectSection, true)
    let backgroundCount = [...sectionRequests.current.keys()].filter((key) => key !== prioritySection.current).length
    const activeGroup = sections.find((item) => item.label === activeSection)
    const backgroundOrder = [...(activeGroup?.subsections.map((item) => item.key) ?? []), ...Object.keys(deferred)]
    for (const key of backgroundOrder) {
      if (backgroundCount >= 2) break
      if (!canFetchDeferredSection(data.vendor, key) || key === activeObjectSection || deferred[key] <= 0 || sectionResults[key] !== undefined || sectionRequests.current.has(key)) continue
      start(key, false)
      backgroundCount++
    }
  }, [activeObjectSection, activeSection, sourceIdentity, data.vendor, deferred, sectionResults, sections])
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
  const subsectionRows = unifiedInterfaces ? unifiedRows : subsection?.rows ?? EMPTY_ROWS
  const subtypeTabs = useMemo(() => subtypeFilterTabs(activeObjectSection, subsectionRows), [activeObjectSection, subsectionRows])
  const activeSubtype = subtypeTabs.some((item) => item.id === subtypeChoices[activeObjectSection]) ? subtypeChoices[activeObjectSection] : 'all'
  const isAddressSection = activeObjectSection === 'addresses' || activeObjectSection === 'addresses_ipv6'
  const addressFilterKey = `${sourceIdentity}:${activeObjectSection}`
  const activeAddressKinds = addressFilters[addressFilterKey] ?? EMPTY_ADDRESS_KINDS
  const scopes = useMemo(() => {
    const rowsForScope = activeSection === 'Diagnostics & Coverage'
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
  }, [activeSection, sections, subsectionRows])
  const view = views[activeObjectSection] ?? { search: '' }
  const search = view.search
  const deferredSearch = useDeferredValue(search)
  const searchCol = view.searchCol ?? '__all__'
  const sortCol = view.sortCol ?? null
  const sortAsc = view.sortAsc ?? true
  const effectiveScope = scopes.includes(scope) ? scope : ''
  const allColumns = useMemo(() => rowColumns(subsectionRows, activeObjectSection, data.vendor), [subsectionRows, activeObjectSection, data.vendor])
  const preferredColumns = useMemo(() => defaultColumns(subsectionRows, activeObjectSection, data.vendor, allColumns), [subsectionRows, activeObjectSection, data.vendor, allColumns])
  const columns = view.columns ?? preferredColumns
  function updateView(change: Partial<SectionViewState>) { setViews((current) => ({ ...current, [activeObjectSection]: { ...view, ...change } })); setSelectedRow(null) }
  function setSearch(value: string) { updateView({ search: value }) }
  function toggleSort(col: string) {
    if (sortCol === col) {
      setViews((current) => ({ ...current, [activeObjectSection]: { ...view, sortAsc: !sortAsc } }))
    } else {
      setViews((current) => ({ ...current, [activeObjectSection]: { ...view, sortCol: col, sortAsc: true } }))
    }
  }
  function setSourceSection(value: string, section = activeSection) { setSubsectionChoices((current) => ({ ...current, [section]: value })); setSelectedRow(null) }
  function changeSection(value: string) {
    setPendingUserGroupTarget(null)
    if (onSectionChange) onSectionChange(value)
    else setInternalActiveSection(value)
    setSelectedRow(null)
  }
  function changeScope(value: string) { setScope(value); setSelectedRow(null) }
  function navigateToUserGroup(name: string, vdom: string) {
    const targetRow = sections
      .find((section) => section.label === 'Users & Auth')?.subsections
      .find((subsection) => subsection.key === 'user_groups')?.rows
      .find((row) => row.name === name && row.vdom === vdom) ?? null
    changeSection('Users & Auth')
    setPendingUserGroupTarget({ name, vdom })
    setSelectedRow(targetRow)
    setSubsectionChoices((current) => ({ ...current, 'Users & Auth': 'user_groups' }))
    setSubtypeChoices((current) => ({ ...current, user_groups: 'all' }))
    setScope(vdom)
    setViews((current) => ({
      ...current,
      user_groups: { ...current.user_groups, search: '', searchCol: '__all__', sortCol: null, sortAsc: true },
    }))
  }
  const filteredRows = useMemo(() => {
    const query = deferredSearch.toLowerCase()
    const matchesSearch = (row: Finding) => {
      if (!query) return true
      if (searchCol && searchCol !== '__all__' && columns.includes(searchCol)) {
        return cellSummary(row[searchCol]).toLowerCase().includes(query) || String(row[searchCol] ?? '').toLowerCase().includes(query)
      }
      return reportSearchText(row).includes(query)
    }
    let rows = subsectionRows.filter((row) => {
      if (pendingUserGroupTarget && activeSection === 'Users & Auth' && activeObjectSection === 'user_groups'
        && row.name === pendingUserGroupTarget.name && row.vdom === pendingUserGroupTarget.vdom) return true
      if (effectiveScope && String(row.scope ?? row.vdom ?? '') !== effectiveScope) return false
      if (!unifiedInterfaces && activeObjectSection && row['Source section'] !== activeObjectSection) return false
      if (isAddressSection && activeAddressKinds.length && !activeAddressKinds.includes(rowSubtypeId(activeObjectSection, row))) return false
      if (!isAddressSection && !unifiedInterfaces && activeSubtype !== 'all' && rowSubtypeId(activeObjectSection, row) !== activeSubtype) return false
      return unifiedInterfaces || matchesSearch(row)
    })
    const compareRows = (left: Finding, right: Finding) => {
      const direction = sortAsc ? 1 : -1
      const valueFor = (row: Finding) => {
        if (sortCol === 'ip' && unifiedInterfaces) return String(row.ip ?? '')
        if (sortCol === 'name' && unifiedInterfaces) return String(row.name ?? '')
        const raw = sortCol ? row[sortCol] : ''
        return raw == null ? '' : typeof raw === 'object' ? cellSummary(raw) : String(raw)
      }
      const aValue = valueFor(left)
      const bValue = valueFor(right)
      if (isAddressSection && (sortCol === 'normalized_value' || sortCol === 'value')) {
        const aIp = numericAddressKey(aValue)
        const bIp = numericAddressKey(bValue)
        if (aIp && bIp) return (aIp.version - bIp.version || (aIp.value < bIp.value ? -1 : aIp.value > bIp.value ? 1 : 0)) * direction
      }
      const aNumber = aValue === '' ? Number.NaN : Number(aValue)
      const bNumber = bValue === '' ? Number.NaN : Number(bValue)
      return !Number.isNaN(aNumber) && !Number.isNaN(bNumber)
        ? (aNumber - bNumber) * direction
        : SORT_COLLATOR.compare(aValue, bValue) * direction
    }
    if (unifiedInterfaces) {
      const matchingRows = rows.filter((row) => (activeSubtype === 'all' || rowSubtypeId(activeObjectSection, row) === activeSubtype) && matchesSearch(row))
      rows = interfaceTopologyViewRows(rows, matchingRows, {
        searching: Boolean(query),
        collapsedIds: collapsedTopologyIds,
        sortKey: sortCol && columns.includes(sortCol) ? sortCol : null,
        ascending: sortAsc,
      })
    } else if (sortCol && columns.includes(sortCol)) {
      rows.sort(compareRows)
    }
    return rows
  }, [subsectionRows, effectiveScope, activeObjectSection, activeSection, activeSubtype, activeAddressKinds, isAddressSection, deferredSearch, searchCol, sortCol, sortAsc, columns, unifiedInterfaces, pendingUserGroupTarget, collapsedTopologyIds])
  const topologyParents = subsectionRows.filter((row) => Number(row.topology_child_count ?? 0) > 0)
  const allTopologyCollapsed = topologyParents.length > 0 && topologyParents.every((row) => collapsedTopologyIds.has(topologyRowIdentity(row, subsectionRows.indexOf(row))))
  function toggleTopology(id: string) {
    setCollapsedTopologyState((state) => {
      const current = state.key === topologyStateKey ? state.ids : EMPTY_TOPOLOGY_IDS
      const next = new Set(current)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return { key: topologyStateKey, ids: next }
    })
  }
  const subtypeTotalCount = activeSubtype === 'all' ? subsectionRows.length : (subtypeTabs.find((item) => item.id === activeSubtype)?.count ?? subsectionRows.length)
  const subsectionCount = search || effectiveScope || activeSubtype !== 'all' ? `${filteredRows.length} of ${subtypeTotalCount}` : subsectionRows.length
  const matchingAuditState =
    supportsSecurityAudit && data.source_evidence && auditState
    && auditState.vendor === data.vendor && auditState.sourceEvidence === data.source_evidence
    && auditState.digest === data.source_digest
      ? auditState
      : null
  const auditData = matchingAuditState?.data ?? null
  const auditLoading = supportsSecurityAudit && Boolean(data.source_evidence) && !matchingAuditState
  const auditError = matchingAuditState?.error ?? null
  const matchingPmData =
    supportsPmLookup && data.source_evidence && pmState
    && pmState.vendor === data.vendor && pmState.sourceEvidence === data.source_evidence
      ? pmState.data
      : null
  const matchingSslToIpsecData =
    supportsSecurityAudit && data.vendor === 'fortigate' && data.source_evidence && sslToIpsecState
    && sslToIpsecState.vendor === data.vendor && sslToIpsecState.sourceEvidence === data.source_evidence
      ? (Object.values(sslToIpsecState.byVdom)[0] ?? null)
      : null
  const initialLifecycle = isLifecycleCardData(summary.lifecycle) ? summary.lifecycle : null
  const activeLifecycle = resolvedLifecycle ?? initialLifecycle

  useEffect(() => () => {
    auditRequest.current?.abort()
    auditRequest.current = null
  }, [data.vendor, data.source_evidence, data.source_digest])

  const prefetchAudit = activeSection === 'Overview' && overviewTab === 'summary'
  useEffect(() => {
    if (!supportsSecurityAudit || !data.source_evidence || !data.vendor || auditRequest.current) return
    if (!prefetchAudit && activeSection !== 'Security Audit') return
    const vendor = data.vendor
    const evidence = data.source_evidence
    const digest = data.source_digest
    const start = () => {
      const controller = new AbortController()
      auditRequest.current = controller
      void fetchSecurityAudit(vendor, evidence, { signal: controller.signal }).then(
        (result) => {
          if (!controller.signal.aborted) {
            setAuditState({ vendor, sourceEvidence: evidence, digest, data: result, error: null })
          }
        },
        (err: unknown) => {
          if (controller.signal.aborted) return
          auditRequest.current = null
          setAuditState({
            vendor,
            sourceEvidence: evidence,
            digest,
            data: null,
            error: err instanceof Error ? err.message : 'Security audit failed',
          })
        },
      )
    }
    if (!prefetchAudit) {
      start()
      return
    }

    // Give the browser a chance to paint Overview before starting the audit.
    let timer: ReturnType<typeof setTimeout> | undefined
    const schedule = () => { timer = setTimeout(start, 0) }
    const frame = typeof requestAnimationFrame === 'function' ? requestAnimationFrame(schedule) : undefined
    if (frame === undefined) schedule()
    return () => {
      if (frame !== undefined) cancelAnimationFrame(frame)
      clearTimeout(timer)
    }
  }, [supportsSecurityAudit, prefetchAudit, activeSection, data.vendor, data.source_evidence, data.source_digest])
  const reportTabs = useMemo(
    () => {
      const hasSection = (label: string) => sections.some((item) => item.label === label && item.subsections.some((part) => part.rows.length > 0))
      return [
        'Overview',
        ...(supportsSecurityAudit ? ['Security Audit'] : []),
        ...(supportsPmLookup ? ['PM Lookup'] : []),
        'Policies & NAT',
        'Objects',
        'Interfaces & Network',
        ...(hasSection('Security Profiles') ? ['Security Profiles'] : []),
        'VPN',
        ...(hasSection('Users & Auth') ? ['Users & Auth'] : []),
        ...(hasSection('WiFi & Switch') ? ['WiFi & Switch'] : []),
        ...(hasSection('System & Logs') ? ['System & Logs'] : []),
        ...(sections.some((item) => item.label === 'Diagnostics & Coverage' && item.subsections.some((part) => part.rows.length > 0)) || validationRows.length > 0 ? ['Diagnostics & Coverage'] : []),
        ...(hasSection('Additional sections') ? ['Additional sections'] : []),
        ...(showPortableCliSection ? ['Portable CLI'] : []),
        ...(showConvertSection ? ['Convert / Migrate'] : []),
      ]
    },
    [sections, supportsSecurityAudit, supportsPmLookup, showConvertSection, showPortableCliSection, validationRows.length],
  )
  const baseObjectTabs = isFortiGateWifiSwitch
    ? sourceSections
    : sourceSections.filter((key) => (
      key === activeObjectSection
      || (isFortiGateNetwork && key === 'sdwan')
      || deferred?.[key]
      || active?.subsections.find((item) => item.key === key)?.rows.length
    ))
  const objectTabs = [
    ...baseObjectTabs,
    ...(supportsDiagnosticTools && activeSection === 'Policies & NAT' ? ['policy_lookup'] : []),
    ...((supportsDiagnosticTools || supportsJuniperRouteLookup) && activeSection === 'Interfaces & Network' ? ['route_lookup'] : []),
    ...(supportsSecurityAudit && data.vendor === 'fortigate' && activeSection === 'VPN' ? ['ssl_to_ipsec'] : []),
    ...(activeSection === 'Diagnostics & Coverage' && (validationRows.length > 0 || activeObjectSection === 'config_warnings') ? ['config_warnings'] : []),
  ]
  const subsectionLabel = (key: string) => (
    key === 'vpn_inspector'
      ? (data.vendor === 'palo_alto' ? 'IPSec Inspector' : 'Site-to-Site Inspector')
      : key === 'policy_lookup'
        ? 'Policy Lookup'
        : key === 'route_lookup'
          ? 'Route Lookup'
          : key === 'ssl_to_ipsec'
            ? 'SSL-to-IPSec Assistant'
            : key === 'config_warnings'
              ? 'Config Warnings'
              : fieldLabel(key)
  )
  const COMPACT_TAB_LABELS: Record<string, string> = {
    interface_topology: 'Topology',
    router_bgp: 'BGP',
    router_ospf: 'OSPF',
    router_ospf6: 'OSPFv3',
    router_rip: 'RIP',
  }
  const tabRawCount = (item: string): number | null => {
    if (deferred?.[item] !== undefined) return deferred[item]
    if (item === 'policy_lookup' || item === 'route_lookup' || item === 'ssl_to_ipsec') return null
    if (item === 'config_warnings') return errorCount + warningCount
    if (item === 'sdwan') {
      const sdwanRows = effectiveSubsections.find((section) => section.key === 'sdwan')?.rows ?? EMPTY_ROWS
      return sdwanRows.reduce((sum, entry) => sum + (Array.isArray(entry.services) ? entry.services.length : 0), 0)
    }
    if (item === 'interface_topology' && activeSection === 'Interfaces & Network') return unifiedRows.length
    return effectiveSubsections.find((section) => section.key === item)?.rows.length ?? 0
  }
  const explicitChoice = subsectionChoices[activeSection]
  const emptyTabCount = objectTabs.filter((item) => tabRawCount(item) === 0 && item !== explicitChoice).length
  const emptyTabsVisible = Boolean(showEmptyTabs[activeSection])
  const visibleTabs = objectTabs.filter((item) => emptyTabsVisible || tabRawCount(item) !== 0 || item === explicitChoice)
  const visibleObjectTabs = activeSection === 'Objects' ? groupObjectTabs(visibleTabs) : visibleTabs
  const isSingletonGrid =
    activeSection === 'System & Logs'
    && activeObjectSection !== 'config_warnings'
    && subsectionRows.length === 1
    && filteredRows.length === 1
    && !search
    && !effectiveScope
    && activeSubtype === 'all'
  const tabLabel = (item: string) => {
    if (item === 'policy_lookup') return 'Policy Lookup'
    if (item === 'route_lookup') return 'Route Lookup'
    if (item === 'ssl_to_ipsec') return 'SSL-to-IPSec Assistant'
    if (item === 'config_warnings') return `Config Warnings (${(errorCount + warningCount).toLocaleString()})`
    if (item === 'sdwan') return `SD-WAN (${tabRawCount(item) ?? 0})`
    const count = activeObjectSection === item
      ? subsectionCount
      : (tabRawCount(item) ?? 0)
    const label = COMPACT_TAB_LABELS[item] ?? subsectionLabel(item)
    return `${label} (${count})`
  }
  const pendingTargetIndex = pendingUserGroupTarget && activeSection === 'Users & Auth' && activeObjectSection === 'user_groups'
    ? filteredRows.findIndex((row) => row.name === pendingUserGroupTarget.name && row.vdom === pendingUserGroupTarget.vdom)
    : -1
  const selectedIndex = pendingTargetIndex >= 0 ? pendingTargetIndex : selectedRow ? filteredRows.indexOf(selectedRow) : -1
  const currentSelected = selectedIndex >= 0 ? selectedRow : unifiedInterfaces && selectedRow && subsectionRows.includes(selectedRow) ? selectedRow : null
  useEffect(() => {
    if (!pendingObjectTarget || pendingObjectTarget.sourceIdentity !== sourceIdentity) return
    const target = sections.find((section) => section.label === 'Objects')?.subsections
      .find((item) => item.key === pendingObjectTarget.section)?.rows
      .find((row) => row.object_id === pendingObjectTarget.objectId)
    if (target) {
      // Apply the queued navigation after the deferred section data arrives.
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setSelectedRow(target)
      setScope(String(target.scope ?? target.vdom ?? ''))
      setPendingObjectTarget(null)
    }
  }, [pendingObjectTarget, sections, sourceIdentity])
  function navigateToObject(objectId: string, section: string) {
    const target = sections.find((item) => item.label === 'Objects')?.subsections
      .find((item) => item.key === section)?.rows
      .find((row) => row.object_id === objectId)
    setSourceSection(section, 'Objects')
    if (target) {
      setSelectedRow(target)
      setScope(String(target.scope ?? target.vdom ?? ''))
      setPendingObjectTarget(null)
    } else {
      setPendingObjectTarget({ objectId, section, sourceIdentity })
    }
  }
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
  const vendorDisplayName = VENDOR_DISPLAY_NAMES[String(data.vendor ?? '')] || String(data.vendor || 'Configuration')
  const systemItems = extendedSystemOverviewItems(data, auditData, activeLifecycle)
  const HERO_DUPLICATE_LABELS = new Set(['Hostname', 'Model', 'Firmware Version', 'Software Version', 'Timezone'])
  const filteredSystemItems = systemItems.filter((item) => !HERO_DUPLICATE_LABELS.has(item.label))
  const displaySystemItems = filteredSystemItems.length > 0 ? filteredSystemItems : systemItems
  const scopeList = Array.isArray(summary.scopes) && summary.scopes.length > 0 ? summary.scopes.join(', ') : null
  const haInfo = useMemo(() => haOverviewInfo(data), [data])
  const heroInfo = applianceHeroInfo(data, vendorDisplayName, activeLifecycle, auditData)
  const legendItems = useMemo(() => sectionLegend(activeObjectSection, subsectionRows), [activeObjectSection, subsectionRows])

  const selectedReportRequest = workspace?.selectedReportSection ?? null
  const lastHandledSeqRef = useRef(0)
  useEffect(() => {
    if (!selectedReportRequest || selectedReportRequest.seq === lastHandledSeqRef.current) return
    lastHandledSeqRef.current = selectedReportRequest.seq
    let active = true
    queueMicrotask(() => {
      if (!active) return
      if (selectedReportRequest.section === 'Portable CLI' && onOpenPortableCli) {
        onOpenPortableCli()
      } else if (reportTabs.includes(selectedReportRequest.section)) {
        if (onSectionChange) onSectionChange(selectedReportRequest.section)
        else setInternalActiveSection(selectedReportRequest.section)
        setSelectedRow(null)
      }
    })
    return () => { active = false }
  }, [selectedReportRequest, reportTabs, onOpenPortableCli, onSectionChange])

  useEffect(() => {
    if (!setWorkspaceMeta) return
    const vendorLabel = VENDOR_DISPLAY_NAMES[String(data.vendor ?? '')] || String(data.vendor || 'Configuration')
    const filename = String(data.source_evidence?.source_name || data.acquisition || 'Loaded source')
    const sidebarSections = reportTabs.map((label) => {
      if (label === 'Overview') return { label, count: null }
      if (label === 'Policies & NAT') return { label, count: counts.policies }
      if (label === 'Objects') return { label, count: counts.objects }
      if (label === 'Interfaces & Network') return { label, count: counts.interfaces }
      if (label === 'Security Audit') {
        if (!auditData) return { label, count: null }
        const actionable = auditData.quick_audit.high_count + auditData.quick_audit.med_count
        return {
          label,
          count: actionable,
          tone: auditData.quick_audit.high_count > 0 ? ('danger' as const) : auditData.quick_audit.med_count > 0 ? ('warning' as const) : undefined,
        }
      }
      if (label === 'PM Lookup') {
        if (!matchingPmData) return { label, count: null }
        const { fail, warn } = matchingPmData.summary
        return {
          label,
          count: fail + warn,
          tone: fail > 0 ? ('danger' as const) : warn > 0 ? ('warning' as const) : undefined,
        }
      }
      if (label === 'Convert / Migrate' || label === 'Portable CLI') {
        return { label, count: null, group: 'migration' as const }
      }
      if (label === 'Diagnostics & Coverage') {
        return { label, count: null, group: 'debug' as const }
      }
      const grp = sections.find((s) => s.label === label)
      const count = reportSectionRowCount(grp)
      const pendingCount = grp?.subsections.reduce((total, section) =>
        total + (section.rows.length ? 0 : deferred?.[section.key] ?? 0), 0) ?? 0
      return { label, count: count === null ? null : count + pendingCount }
    }).filter((sec) => {
      if (sec.label === 'Overview' || sec.label === 'Security Audit' || sec.label === 'PM Lookup' || sec.label === 'Convert / Migrate' || sec.label === 'Portable CLI' || sec.label === 'Diagnostics & Coverage') return true
      return sec.count !== 0
    })
    setWorkspaceMeta({
      vendorLabel,
      filename,
      errors: errorCount,
      warnings: warningCount,
      activeSection,
      activeSubsectionLabel: activeObjectSection === 'policy_lookup'
        ? 'Policy Lookup'
        : activeObjectSection === 'route_lookup'
          ? 'Route Lookup'
          : activeObjectSection === 'ssl_to_ipsec'
            ? 'SSL-to-IPSec Assistant'
            : activeObjectSection === 'config_warnings'
              ? 'Config Warnings'
              : unifiedInterfaces
                ? 'Interface Topology'
                : fieldLabel(activeObjectSection),
      reportSections: sidebarSections,
    })
  }, [data.vendor, data.source_evidence, data.acquisition, activeSection, activeObjectSection, unifiedInterfaces, counts, errorCount, warningCount, sections, reportTabs, matchingPmData, auditData, validationRows.length, setWorkspaceMeta, deferred])

  function renderOverviewMetric(item: OverviewMetric) {
    const className = `fw-summary-tile${item.tone ? ` is-${item.tone}` : ''}${item.section ? '' : ' is-static'}`
    const content = (
      <>
        <span className="fw-summary-tile-top">
          <span className="fw-summary-tile-label">{item.label}</span>
          {item.section && <span className="fw-summary-tile-arrow" aria-hidden="true">›</span>}
        </span>
        <strong className={`fw-summary-tile-value${item.value === null ? ' is-muted' : ''}`}>
          {item.value === null ? '—' : item.value.toLocaleString()}
        </strong>
      </>
    )
    if (item.section) {
      return (
        <button
          key={item.label}
          type="button"
          className={className}
          onClick={() => { changeSection(item.section!); if (item.objectSection) setSourceSection(item.objectSection, item.section) }}
        >
          {content}
        </button>
      )
    }
    return <div key={item.label} className={className}>{content}</div>
  }

  return <section className="source-report" aria-labelledby="report-title">
    <h2 id="report-title" className="visually-hidden">Source inventory</h2>
    {exportError && <ErrorBanner message={exportError} />}
    {exportStatus && <Toast message={exportStatus} onDismiss={onDismissExportStatus} />}
    <div role="tabpanel" id={`report-panel-${encodeURIComponent(activeSection)}`} aria-label={activeSection} tabIndex={0}>
      {activeSection === 'Overview' ? <div key="Overview" className="fw-panel-enter">
        {(supportsDiagnosticTools || supportsJuniperConfigDiff) && (
          <nav className="report-object-tabs fw-tablist" role="tablist" aria-label="Overview subsections" onKeyDown={tabKeyboard}>
            <button
              type="button"
              role="tab"
              aria-selected={overviewTab === 'summary'}
              className={`fw-tab-btn${overviewTab === 'summary' ? ' active' : ''}`}
              onClick={() => setOverviewTab('summary')}
            >
              Summary
            </button>
            {supportsDiagnosticTools && <button
              type="button"
              role="tab"
              aria-selected={overviewTab === 'packet_trace'}
              className={`fw-tab-btn${overviewTab === 'packet_trace' ? ' active' : ''}`}
              onClick={() => setOverviewTab('packet_trace')}
            >
              Trace Packet
            </button>}
            <button
              type="button"
              role="tab"
              aria-selected={overviewTab === 'config_diff'}
              className={`fw-tab-btn${overviewTab === 'config_diff' ? ' active' : ''}`}
              onClick={() => setOverviewTab('config_diff')}
            >
              Config Diff
            </button>
          </nav>
        )}
        {supportsDiagnosticTools && data.source_evidence && overviewTab === 'packet_trace' ? (
          <PacketTracePanel
            vendor={data.vendor ?? ''}
            sourceEvidence={data.source_evidence}
            sections={sectionsData}
          />
        ) : (supportsDiagnosticTools || supportsJuniperConfigDiff) && data.source_evidence && overviewTab === 'config_diff' ? (
          <ConfigDiffPanel
            vendor={data.vendor ?? ''}
            sourceEvidence={data.source_evidence}
            currentFilename={String(data.source_evidence.source_name || data.acquisition || 'Loaded source')}
          />
        ) : <>
        {data.collection != null && (
          <div className="fw-overview-top-bar">
            <div className="fw-overview-meta">
              <div className="report-count-note">
                <p>Collection: {String(asRecord(data.collection).status ?? 'Unknown')} · Method: {String(asRecord(data.collection).method ?? 'Not reported')}</p>
                {Array.isArray(asRecord(data.collection).warnings) && <ul>{(asRecord(data.collection).warnings as unknown[]).map((warning, index) => <li key={index}>{String(safeValue(warning))}</li>)}</ul>}
              </div>
            </div>
          </div>
        )}

        <section className="fw-card fw-card-flex fw-hero-card" aria-label="Appliance overview">
          <div className="fw-hero-heading">
            <div className="fw-hero-eyebrow">{heroInfo.eyebrow}</div>
            <div className="fw-hero-title fw-mono">{heroInfo.title}</div>
            {(heroInfo.subtitle || scopeList) && (
              <div className="fw-hero-sub">
                {heroInfo.subtitle}
                {scopeList ? `${heroInfo.subtitle ? ' · ' : ''}Scopes: ${scopeList}` : ''}
              </div>
            )}
          </div>
          {(heroInfo.badges.length > 0 || errorCount > 0 || warningCount > 0) && (
            <div className="fw-hero-badges">
              {heroInfo.badges.map((badge, idx) => (
                badge.targetSection ? (
                  <button
                    key={`${badge.text}-${idx}`}
                    type="button"
                    id={badge.id}
                    className={`fw-badge fw-badge-${badge.variant} fw-badge-link`}
                    onClick={() => changeSection(badge.targetSection!)}
                  >
                    {badge.text}
                  </button>
                ) : (
                  <span key={`${badge.text}-${idx}`} id={badge.id} className={`fw-badge fw-badge-${badge.variant}`}>
                    {badge.text}
                  </span>
                )
              ))}
              {(errorCount > 0 || warningCount > 0) && (
                <button
                  type="button"
                  className={`fw-badge fw-badge-${errorCount > 0 ? 'deny' : 'warn'} fw-badge-link`}
                  onClick={() => { changeSection('Diagnostics & Coverage'); setSourceSection('config_warnings', 'Diagnostics & Coverage') }}
                >
                  Config Warnings: {(errorCount + warningCount).toLocaleString()}
                </button>
              )}
            </div>
          )}
        </section>

        <div className={`fw-overview-bento${!activeLifecycle ? ' fw-overview-bento-single' : ''}`}>
          <div className="fw-overview-main">
            <section className="fw-card fw-overview-panel" aria-labelledby="system-overview-title">
              <div className="fw-overview-panel-head">
                <h3 className="fw-overview-panel-title" id="system-overview-title">System &amp; Network</h3>
              </div>
              <dl className="fw-spec-list" aria-labelledby="system-overview-title">
                {displaySystemItems.map((item) => (
                  <div key={item.label} className="fw-spec-row">
                    <dt className="fw-spec-label">{item.label}</dt>
                    <dd className="fw-spec-val-wrap">
                      <span className={item.value == null ? 'fw-spec-val system-overview-missing' : 'fw-spec-val'}>
                        {item.value ?? '—'}
                      </span>
                      {item.detail && <span className="fw-spec-detail">{item.detail}</span>}
                    </dd>
                  </div>
                ))}
              </dl>
            </section>

            {haInfo && (
              haInfo.enabled ? (
                <section className="fw-card fw-overview-panel fw-ha-panel" aria-labelledby="ha-overview-title">
                  <div className="fw-overview-panel-head">
                    <h3 className="fw-overview-panel-title" id="ha-overview-title">High Availability</h3>
                    <span className={`fw-badge fw-badge-${haInfo.badgeVariant}`}>{haInfo.badgeText}</span>
                  </div>
                  <div className="fw-ha-summary">
                    <div className="fw-ha-title">{haInfo.title}</div>
                    <div className="fw-ha-sub">{haInfo.subtitle}</div>
                  </div>
                  {haInfo.items.length > 0 && (
                    <dl className="fw-spec-list fw-spec-list-compact" aria-label="High Availability details">
                      {haInfo.items.map((item) => (
                        <div key={item.label} className="fw-spec-row">
                          <dt className="fw-spec-label">{item.label}</dt>
                          <dd className="fw-spec-val-wrap">
                            <span className="fw-spec-val">{item.value ?? '—'}</span>
                          </dd>
                        </div>
                      ))}
                    </dl>
                  )}
                </section>
              ) : (
                <section className="fw-card fw-overview-panel fw-ha-panel fw-ha-panel-compact" aria-labelledby="ha-overview-title">
                  <div className="fw-ha-compact-main">
                    <h3 className="fw-overview-panel-title" id="ha-overview-title">High Availability</h3>
                    <span className="fw-ha-compact-text">{haInfo.title}</span>
                  </div>
                  <span className={`fw-badge fw-badge-${haInfo.badgeVariant}`}>{haInfo.badgeText}</span>
                </section>
              )
            )}
          </div>

          {activeLifecycle && (
            <div className="fw-overview-aside">
              <LifecycleCard lifecycle={activeLifecycle} onLifecycleResolved={setResolvedLifecycle} />
            </div>
          )}
        </div>

        <PublicExposureCard
          vendor={data.vendor ?? ''}
          sourceEvidence={data.source_evidence}
          audit={auditData}
          liveDeviceAccess={liveDeviceAccess}
          exposureWarnings={exposureWarnings}
          onInspectValidation={() => { changeSection('Diagnostics & Coverage'); setSourceSection('config_warnings', 'Diagnostics & Coverage') }}
        />

        <section className="fw-card fw-overview-panel fw-overview-summary-panel" aria-labelledby="configuration-summary-title">
          <div className="fw-overview-panel-head">
            <h3 className="fw-overview-panel-title" id="configuration-summary-title">Configuration summary</h3>
            {unsupportedCount !== null && sectionsData.unresolved_references != null && (
              <span className="fw-summary-meta-pill">
                Unsupported / source-only: {unsupportedCount.toLocaleString()}
              </span>
            )}
          </div>
          <div className="fw-summary-strip" role="region" aria-labelledby="configuration-summary-title">
            {overviewMetrics.map(renderOverviewMetric)}
          </div>
        </section>
        </>}
      </div> : activeSection === 'Security Audit' ? (
        <div key="Security Audit" className="fw-panel-enter">
          <section className="fw-card fw-card-flex fw-hero-card" aria-label="Security audit summary">
            <div className="fw-hero-heading">
              <div className="fw-hero-eyebrow">Security Audit</div>
              <div className="fw-hero-title fw-mono">{heroInfo.title}</div>
              {heroInfo.subtitle && <div className="fw-hero-sub">{heroInfo.subtitle}</div>}
            </div>
            <div className="fw-hero-badges">
              {heroInfo.badges
                .filter((b) => b.targetSection === 'Security Audit')
                .map((badge, idx) => (
                  <span key={`${badge.text}-${idx}`} className={`fw-badge fw-badge-${badge.variant}`}>
                    {badge.text}
                  </span>
                ))}
            </div>
          </section>

          {supportsSecurityAudit && data.source_evidence ? (
            <SecurityAuditPanel
              vendor={data.vendor ?? ''}
              sourceEvidence={data.source_evidence}
              liveDeviceAccess={liveDeviceAccess}
              initialAudit={auditData}
              managedExternally
              externalLoading={auditLoading}
              externalError={auditError}
            />
          ) : null}
        </div>
      ) : activeSection === 'PM Lookup' && supportsPmLookup && data.source_evidence ? (
        <div key="PM Lookup" className="fw-panel-enter">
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
        </div>
      ) : activeSection === 'Convert / Migrate' && showConvertSection && data.source_evidence ? (
        <UnifiedMigrationWorkflow
          preview={data}
          sourceEvidence={data.source_evidence}
          sourceKey={data.source_digest || String(data.source_evidence.source_name || data.vendor)}
        />
      ) : (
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
                      onClick={() => setSourceSection(item)}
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
                onClick={() => setShowEmptyTabs((current) => ({ ...current, [activeSection]: !emptyTabsVisible }))}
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
                onClick={() => setShowEmptyTabs((current) => ({ ...current, [activeSection]: !emptyTabsVisible }))}
              >
                {emptyTabsVisible ? `Hide empty tabs (${emptyTabCount})` : `+ Show empty tabs (${emptyTabCount})`}
              </button>
            )}
          </div>
        )}
        {objectTabs.filter((item) => item !== activeObjectSection).map((item) => <div key={item} hidden role="tabpanel" id={`subsection-panel-${encodeURIComponent(item)}`} aria-labelledby={`subsection-tab-${encodeURIComponent(item)}`} />)}
        <div key={`${activeSection}:${activeObjectSection}`} className="fw-panel-enter" role="tabpanel" id={`subsection-panel-${encodeURIComponent(activeObjectSection)}`} aria-labelledby={`subsection-tab-${encodeURIComponent(activeObjectSection)}`}>
          {activeObjectSection === 'config_warnings' ? (
            <ValidationReport data={data} reportScope={scope} onReportScope={changeScope} active />
          ) : activeObjectSection === 'policy_lookup' && supportsDiagnosticTools && data.source_evidence ? (
            <PolicyLookupPanel
              vendor={data.vendor ?? ''}
              sourceEvidence={data.source_evidence}
              sections={sectionsData}
            />
          ) : activeObjectSection === 'route_lookup' && (supportsDiagnosticTools || supportsJuniperRouteLookup) && data.source_evidence ? (
            <RouteLookupPanel
              vendor={data.vendor ?? ''}
              sourceEvidence={data.source_evidence}
              sections={sectionsData}
            />
          ) : activeObjectSection === 'ssl_to_ipsec' && supportsSecurityAudit && data.vendor === 'fortigate' && data.source_evidence ? (
            <SslToIpsecPanel
              vendor={data.vendor ?? ''}
              sourceEvidence={data.source_evidence}
              initialData={matchingSslToIpsecData}
              onLoaded={(vdomKey, res) => {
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
            />
          ) : activeObjectSection === 'sdwan' && data.vendor === 'fortigate' ? (
            <>
              {scopes.length > 0 && (
                <div className="report-toolbar fw-table-toolbar sdwan-scope-bar">
                  <div className="report-filter-controls">
                    <select aria-label="Filter report scope" value={effectiveScope} onChange={(event) => changeScope(event.target.value)}>
                      <option value="">All scopes</option>
                      {scopes.map((item) => <option key={item} value={item}>{item}</option>)}
                    </select>
                  </div>
                </div>
              )}
              <SdwanView rows={subsectionRows} scope={effectiveScope} />
            </>
          ) : awaitingSection ? (
            typeof activeSectionError === 'string' ? (
              <>
                <ErrorBanner message={activeSectionError} />
                <button type="button" className="secondary-button" onClick={() => setSectionState((current) => {
                  const results = { ...current.results }
                  delete results[activeObjectSection]
                  return { ...current, results }
                })}>Retry</button>
              </>
            ) : <LoadingState label="Loading report rows…" />
          ) : <>
          {activeObjectSection === 'ssl_vpn_settings' && supportsSecurityAudit && data.vendor === 'fortigate' && (
            <div className="fw-ssl-ipsec-callout" role="note">
              <span>Planning a migration from SSL-VPN to Dial-up IPSec (IKEv2)?</span>
              <button
                type="button"
                className="secondary-button button-compact"
                onClick={() => setSourceSection('ssl_to_ipsec')}
              >
                Open SSL-to-IPSec Assistant →
              </button>
            </div>
          )}
          {isAddressSection && <ObjectFilterBar
            rows={subsectionRows}
            selectedKinds={activeAddressKinds}
            onSelectedKindsChange={(kinds) => {
              setAddressFilters((current) => ({ ...current, [addressFilterKey]: kinds }))
              setSelectedRow(null)
            }}
            totalCount={Number(asRecord(summary.address_inventory).total ?? (subsectionRows.length + (deferred?.[activeObjectSection] ?? 0)))}
          />}
          {isAddressSection && data.source_evidence && (data.vendor === 'fortigate' || data.vendor === 'palo_alto') && <ObjectAnalysisPanel
            vendor={data.vendor}
            sourceEvidence={data.source_evidence}
            onNavigateObject={navigateToObject}
          />}
          {!isAddressSection && subtypeTabs.length > 0 && (
            <nav className="fw-subtablist" role="tablist" aria-label="Object type filters" onKeyDown={tabKeyboard}>
              {subtypeTabs.map((sub) => (
                <button
                  key={sub.id}
                  type="button"
                  role="tab"
                  aria-selected={activeSubtype === sub.id}
                  className={`fw-subtab-btn${activeSubtype === sub.id ? ' active' : ''}`}
                  onClick={() => {
                    setSubtypeChoices((current) => ({ ...current, [activeObjectSection]: sub.id }))
                    setSelectedRow(null)
                  }}
                >
                  {sub.label} ({sub.count.toLocaleString()})
                </button>
              ))}
            </nav>
          )}
          {!isSingletonGrid && (
            <div className="report-toolbar fw-table-toolbar">
              <label className="report-search-control"><span className="visually-hidden">Search report rows</span><input type="search" value={search} placeholder={unifiedInterfaces ? 'Filter topology rows...' : 'Filter rows...'} onChange={(event) => setSearch(event.target.value)} /></label>
              <div className="report-filter-controls">
                <select aria-label="Search column scope" className="fw-table-col-select" value={searchCol} onChange={(event) => updateView({ searchCol: event.target.value })}>
                  <option value="__all__">All columns</option>
                  {columns.map((col) => <option key={col} value={col}>{fieldLabel(col)}</option>)}
                </select>
                {scopes.length > 0 && <select aria-label="Filter report scope" value={effectiveScope} onChange={(event) => changeScope(event.target.value)}><option value="">All scopes</option>{scopes.map((item) => <option key={item} value={item}>{item}</option>)}</select>}
                <button type="button" className="filter-clear" disabled={!search && !effectiveScope && !sortCol && searchCol === '__all__' && !activeAddressKinds.length} onClick={() => { updateView({ search: '', searchCol: '__all__', sortCol: null }); changeScope(''); setAddressFilters((current) => ({ ...current, [addressFilterKey]: [] })) }}>Clear filters</button>
              </div>
              <div className="fw-table-toolbar-right">
                {unifiedInterfaces && topologyParents.length > 0 && <button type="button" className="secondary-button button-compact" onClick={() => setCollapsedTopologyState({ key: topologyStateKey, ids: allTopologyCollapsed ? new Set() : new Set(topologyParents.map((row) => topologyRowIdentity(row, subsectionRows.indexOf(row)))) })}>{allTopologyCollapsed ? 'Expand All' : 'Collapse All'}</button>}
                <button
                  type="button"
                  className={`secondary-button button-compact fw-wrap-toggle${wrapRows ? ' active' : ''}`}
                  aria-pressed={wrapRows}
                  onClick={() => setWrapRows((current) => !current)}
                  title="Toggle multi-line wrapping for long cell values"
                >
                  Wrap
                </button>
                <button
                  type="button"
                  className="secondary-button button-compact fw-csv-btn"
                  onClick={() => downloadCsvRows(
                    data.vendor === 'palo_alto' && activeObjectSection === 'interface_topology'
                      ? [...new Set([...columns, 'topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth', 'topology_relation_type', 'topology_issues', 'topology_relationships'])].filter((key) => filteredRows.some((row) => Object.hasOwn(row, key)))
                      : columns,
                    filteredRows,
                    `${data.vendor || 'firewall'}_${activeObjectSection || 'report'}.csv`,
                  )}
                  title="Export filtered rows to CSV"
                >
                  ⬇ CSV
                </button>
                <details className="report-column-selector"><summary>Columns ({columns.length})</summary><div>{allColumns.map((key, index) => <label key={key}><input type="checkbox" checked={columns.includes(key)} disabled={index === 0} onChange={(event) => updateView({ columns: allColumns.filter((column) => column === allColumns[0] || (column === key ? event.target.checked : columns.includes(column))) })} />{fieldLabel(key)}</label>)}<button className="filter-clear" type="button" onClick={() => updateView({ columns: undefined })}>Reset columns</button></div></details>
              </div>
            </div>
          )}
          {activeObjectSection === 'vpn_inspector' ? (
            <VpnInspectorView rows={filteredRows} vendor={data.vendor} />
          ) : isSingletonGrid ? (
            <SingletonPropertyGrid row={filteredRows[0]} subsection={activeObjectSection} vendor={data.vendor} />
          ) : (
            <div className={`validation-workspace${currentSelected ? ' has-details' : ''}${unifiedInterfaces ? ' report-topology-view' : ''}`}>
              <SourceRowsTable
                rows={filteredRows}
                columns={columns}
                selected={currentSelected}
                hasSource={subsectionRows.length > 0}
                topology={activeObjectSection === 'interface_topology'}
                subsection={activeObjectSection}
                wrapRows={wrapRows}
                sortCol={sortCol}
                sortAsc={sortAsc}
                onSort={toggleSort}
                collapsedTopologyIds={collapsedTopologyIds}
                onToggleTopology={toggleTopology}
                onSelect={(row) => { setPendingUserGroupTarget(null); setSelectedRow(row) }}
              />
              {currentSelected && <ReportDetails row={currentSelected} subsection={activeObjectSection} vendor={data.vendor} target={selectedGroupTarget ? { label: 'User group', rows: selectedGroupTarget.rows } : undefined} onNavigate={selectedGroupTarget ? () => navigateToUserGroup(selectedGroupTarget.name, selectedGroupTarget.vdom) : undefined} onNavigateObject={navigateToObject} onClose={() => { setPendingUserGroupTarget(null); setPendingObjectTarget(null); setSelectedRow(null) }} previous={selectedIndex > 0 ? () => { setPendingUserGroupTarget(null); setPendingObjectTarget(null); setSelectedRow(filteredRows[selectedIndex - 1]) } : undefined} next={selectedIndex >= 0 && selectedIndex < filteredRows.length - 1 ? () => { setPendingUserGroupTarget(null); setPendingObjectTarget(null); setSelectedRow(filteredRows[selectedIndex + 1]) } : undefined} />}
            </div>
          )}
          </>}
        </div>
        </>
      )}
    </div>
  </section>
}

import './SecurityAuditPanel.css'
import './SourceReport.css'
import './Overview.css'
import './PmLookupPanel.css'
import './VpnInspectorView.css'
import './SingletonPropertyGrid.css'
import './ReportTabs.css'
import './WhereUsedPanel.css'
import './simulatorsAndDiff.css'
import './SslToIpsecPanel.css'
