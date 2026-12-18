import { categoryOf } from '../securityProfiles/categories'
import { identityNavigation } from '../identity/categories'
import { useEffect, useMemo, useRef, useState } from 'react'
import type { PmChecklistResponse, SecurityAuditResponse, SourcePreviewData } from '../../source/types'
import { useWorkspaceOptional } from '../../../context/useWorkspace'
import { fieldLabel } from '../presentation/columns'
import { activeSubsection, FORTIGATE_CORE_WIFI_SWITCH_TABS, reportSectionRowCount } from '../presentation/sectionGrouping'
import { EMPTY_ROWS, VENDOR_DISPLAY_NAMES, type Finding } from '../types'

interface UseReportSelectionParams {
  data: SourcePreviewData
  controlledActiveSection?: string
  onSectionChange?: (section: string) => void
  initialSection: string
  allowMigration: boolean
  onOpenPortableCli?: () => void
}

export function useReportSelection({
  data,
  controlledActiveSection,
  onSectionChange,
  initialSection,
  allowMigration,
  onOpenPortableCli,
}: UseReportSelectionParams) {
  const workspace = useWorkspaceOptional()
  const setWorkspaceMeta = workspace?.setWorkspaceMeta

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
  const [scope, setScope] = useState('')
  const [subsectionChoices, setSubsectionChoices] = useState<Record<string, string>>({})
  const [subtypeChoices, setSubtypeChoices] = useState<Record<string, string>>({})
  const [showEmptyTabs, setShowEmptyTabs] = useState<Record<string, boolean>>({})
  const [selectedRow, setSelectedRow] = useState<Finding | null>(null)
  const [pendingUserGroupTarget, setPendingUserGroupTarget] = useState<{ name: string; vdom: string } | null>(null)
  const [pendingObjectTarget, setPendingObjectTarget] = useState<{ objectId: string; section: string; sourceIdentity: string } | null>(null)

  const snapshot = data.source_digest && data.evidence_id
    ? `${data.source_digest}:${data.evidence_id}`
    : data.source_evidence || data.source_digest || data.vendor
  const [previousSnapshot, setPreviousSnapshot] = useState(snapshot)
  if (snapshot !== previousSnapshot) {
    setPreviousSnapshot(snapshot)
    setSubsectionChoices({})
    setSubtypeChoices({})
    setScope('')
    setPendingUserGroupTarget(null)
    setShowEmptyTabs({})
    setSelectedRow(null)
    setPendingObjectTarget(null)
  }

  function setSourceSection(value: string, section = activeSection) {
    const mapping = identityNavigation(section, data.vendor)
    const category = categoryOf(value, mapping)
    const choiceKey = mapping ? `identity:${data.vendor}:${category}` : category
    setSubsectionChoices((current) => ({ ...current, ...(choiceKey ? { [choiceKey]: value } : {}), [section]: value }))
    setSelectedRow(null)
  }

  function changeSection(value: string) {
    setPendingUserGroupTarget(null)
    if (onSectionChange) onSectionChange(value)
    else setInternalActiveSection(value)
    setSelectedRow(null)
  }

  return {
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
    subtypeChoices,
    setSubtypeChoices,
    showEmptyTabs,
    setShowEmptyTabs,
    selectedRow,
    setSelectedRow,
    pendingUserGroupTarget,
    setPendingUserGroupTarget,
    pendingObjectTarget,
    setPendingObjectTarget,
    setSourceSection,
    changeSection,
  }
}

export function useActiveSubsectionState(params: {
  data: SourcePreviewData
  sections: ReturnType<typeof import('../presentation/sectionGrouping').reportSections>
  activeSection: string
  subsectionChoices: Record<string, string>
  supportsDiagnosticTools: boolean
  supportsJuniperRouteLookup: boolean
  supportsSecurityAudit: boolean
  validationRows: Finding[]
}) {
  const {
    data,
    sections,
    activeSection,
    subsectionChoices,
    supportsDiagnosticTools,
    supportsSecurityAudit,
    validationRows,
  } = params
  const deferred = data.deferred_sections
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
    activeSection === 'Objects' && subsectionChoices.Objects === 'object_analysis' && data.source_evidence &&
      (data.vendor === 'fortigate' || data.vendor === 'palo_alto') ? 'object_analysis' :
    supportsDiagnosticTools && activeSection === 'Policies & NAT' && subsectionChoices[activeSection] === 'policy_lookup'
      ? 'policy_lookup'
      : supportsSecurityAudit && data.vendor === 'fortigate' && activeSection === 'VPN' && subsectionChoices[activeSection] === 'ssl_to_ipsec'
          ? 'ssl_to_ipsec'
          : activeSection === 'Diagnostics & Coverage' && (
            subsectionChoices[activeSection] === 'config_warnings'
            || (!subsectionChoices[activeSection] && !subsection && validationRows.length > 0)
          )
            ? 'config_warnings'
            : ''

  return {
    active,
    isFortiGateWifiSwitch,
    isFortiGateNetwork,
    effectiveSubsections,
    sourceSections,
    subsection,
    activeObjectSection: virtualToolTab || (subsection?.key ?? ''),
  }
}

export function useWorkspaceReportSync(params: {
  data: SourcePreviewData
  sourceIdentity: string
  sections: ReturnType<typeof import('../presentation/sectionGrouping').reportSections>
  deferred: SourcePreviewData['deferred_sections']
  activeSection: string
  activeObjectSection: string
  unifiedInterfaces: boolean
  counts: { policies: number | null; objects: number | null; interfaces: number | null }
  errorCount: number
  warningCount: number
  supportsSecurityAudit: boolean
  supportsPmLookup: boolean
  showConvertSection: boolean
  showPortableCliSection: boolean
  validationRowsLength: number
  auditData: SecurityAuditResponse | null
  matchingPmData: PmChecklistResponse | null
  workspace: ReturnType<typeof useWorkspaceOptional>
  setWorkspaceMeta: NonNullable<ReturnType<typeof useWorkspaceOptional>>['setWorkspaceMeta'] | undefined
  onSectionChange?: (section: string) => void
  onOpenPortableCli?: () => void
  setInternalActiveSection: (section: string) => void
  setSelectedRow: (row: Finding | null) => void
  pendingObjectTarget: { objectId: string; section: string; sourceIdentity: string } | null
  setPendingObjectTarget: (target: { objectId: string; section: string; sourceIdentity: string } | null) => void
  setScope: (scope: string) => void
}) {
  const {
    data,
    sourceIdentity,
    sections,
    deferred,
    activeSection,
    activeObjectSection,
    unifiedInterfaces,
    counts,
    errorCount,
    warningCount,
    supportsSecurityAudit,
    supportsPmLookup,
    showConvertSection,
    showPortableCliSection,
    validationRowsLength,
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
  } = params

  const reportTabs = useMemo(
    () => {
      const hasSection = (label: string) => sections.some((item) => item.label === label && item.subsections.some((part) => part.rows.length > 0 || deferred?.[part.key]))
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
        ...(hasSection('Diagnostics & Coverage') || validationRowsLength > 0 ? ['Diagnostics & Coverage'] : []),
        ...(hasSection('Other Configurations') ? ['Other Configurations'] : []),
        ...(showPortableCliSection ? ['Portable CLI'] : []),
        ...(showConvertSection ? ['Convert / Migrate'] : []),
      ]
    },
    [sections, deferred, supportsSecurityAudit, supportsPmLookup, showConvertSection, showPortableCliSection, validationRowsLength],
  )

  useEffect(() => {
    if (!pendingObjectTarget || pendingObjectTarget.sourceIdentity !== sourceIdentity) return
    const targets = sections.flatMap((section) => section.subsections)
      .find((item) => item.key === pendingObjectTarget.section)?.rows
      .filter((row) => row.object_id === pendingObjectTarget.objectId) ?? []
    if (targets.length > 1) { setPendingObjectTarget(null); return }
    const target = targets[0]
    if (target) {
      // Apply the queued navigation after the deferred section data arrives.
      setSelectedRow(target)
      setScope(String(target.scope ?? target.vdom ?? ''))
      setPendingObjectTarget(null)
    }
  }, [pendingObjectTarget, sections, sourceIdentity, setPendingObjectTarget, setScope, setSelectedRow])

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
  }, [selectedReportRequest, reportTabs, onOpenPortableCli, onSectionChange, setInternalActiveSection, setSelectedRow])

  useEffect(() => {
    if (!setWorkspaceMeta) return
    const vendorLabel = VENDOR_DISPLAY_NAMES[String(data.vendor ?? '')] || String(data.vendor || 'Configuration')
    const filename = String(data.source_evidence?.source_name || data.acquisition || 'Loaded source')
    const sidebarSections = reportTabs.map((label) => {
      if (label === 'Overview') return { label, count: null }
      if (data.vendor === 'cisco_ftd') {
        const group = sections.find(section => section.label === label)
        if (group) {
          const count = group.totalRows - (group.subsections.find(part => part.key === 'interface_topology')?.rows.length ?? 0)
          return label === 'Diagnostics & Coverage'
            ? { label, count: count + validationRowsLength, group: 'debug' as const }
            : { label, count }
        }
      }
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
      return { label, count }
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
              ? 'Config Findings'
              : unifiedInterfaces
                ? 'Interface Topology'
                : fieldLabel(activeObjectSection),
      reportSections: sidebarSections,
    })
  }, [data.vendor, data.source_evidence, data.acquisition, activeSection, activeObjectSection, unifiedInterfaces, counts, errorCount, warningCount, sections, reportTabs, matchingPmData, auditData, validationRowsLength, setWorkspaceMeta, deferred])

  return { reportTabs }
}
