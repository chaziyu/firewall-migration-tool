import { useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from 'react'
import type {
  LifecycleCardData,
  PmChecklistResponse,
  SecurityAuditResponse,
  SourcePreviewData,
  SslToIpsecResponse,
} from '../../source/types'
import { fetchPreviewSection, fetchSecurityAudit, getEvidenceIdentity } from '../../source/sourceApi'
import { reportSections } from '../presentation/sectionGrouping'
import { isLifecycleCardData } from '../presentation/systemOverview'
import { asRecord, asRows } from '../reportFormatting'
import { canFetchDeferredSection, isDeferredVendor, type Finding } from '../types'

type SectionState = {
  sourceIdentity?: string
  vendor?: string
  results: Record<string, Finding[] | string>
  accessedAt?: Record<string, number>
}

const MAX_CACHED_DEFERRED_SECTIONS = 5
const SMALL_REPORT_ROW_LIMIT = 5_000
const MEDIUM_REPORT_ROW_LIMIT = 25_000

export function useReportSections(
  data: SourcePreviewData,
  activeSection: string,
  overviewTab: 'summary' | 'packet_trace' | 'config_diff',
) {
  const sourceIdentity = getEvidenceIdentity(data.source_evidence, data.source_digest)
  const [sectionState, setSectionState] = useState<SectionState>({ results: {} })

  const sectionResults = useMemo(
    () => (sectionState.sourceIdentity === sourceIdentity && sectionState.vendor === data.vendor
      ? sectionState.results
      : {}),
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
  const validationRows = useMemo(() => asRows(sectionsData.validation), [sectionsData.validation])
  const isAnalysisUncached = data.analysis_cached === false
  const totalReportRows = useMemo(() => (
    sections.reduce((total, section) => total + section.totalRows, 0)
    + Object.values(deferred ?? {}).reduce((total, count) => total + count, 0)
  ), [sections, deferred])

  const supportsSecurityAudit = (data.vendor === 'fortigate' || data.vendor === 'palo_alto' || data.vendor === 'cisco_asa' || data.vendor === 'juniper_srx') && Boolean(data.source_evidence)
  const supportsDiagnosticTools = (data.vendor === 'fortigate' || data.vendor === 'palo_alto' || data.vendor === 'cisco_asa') && Boolean(data.source_evidence)
  const supportsPmLookup = supportsDiagnosticTools || (data.vendor === 'juniper_srx' && Boolean(data.source_evidence))
  const supportsJuniperRouteLookup = data.vendor === 'juniper_srx' && Boolean(data.source_evidence)
  const supportsJuniperConfigDiff = data.vendor === 'juniper_srx' && Boolean(data.source_evidence)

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

  useEffect(() => () => {
    auditRequest.current?.abort()
    auditRequest.current = null
  }, [data.vendor, data.source_evidence, data.source_digest])

  const prefetchAudit = (
    activeSection === 'Overview'
    && overviewTab === 'summary'
    && !isAnalysisUncached
    && totalReportRows < MEDIUM_REPORT_ROW_LIMIT
  )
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

  function retrySection(key: string) {
    setSectionState((current) => {
      const results = { ...current.results }
      delete results[key]
      return { ...current, results }
    })
  }

  return {
    sourceIdentity,
    deferred,
    sectionResults,
    setSectionState,
    sectionsData,
    sections,
    summary,
    validationRows,
    retrySection,
    supportsSecurityAudit,
    supportsDiagnosticTools,
    supportsPmLookup,
    supportsJuniperRouteLookup,
    supportsJuniperConfigDiff,
    auditData,
    auditLoading,
    auditError,
    matchingPmData,
    setPmState,
    matchingSslToIpsecData,
    setSslToIpsecState,
    activeLifecycle,
    setResolvedLifecycle,
  }
}

export function useDeferredSectionLoader(params: {
  data: SourcePreviewData
  sourceIdentity: string
  activeSection: string
  activeObjectSection: string
  sections: ReturnType<typeof reportSections>
  sectionResults: Record<string, Finding[] | string>
  setSectionState: Dispatch<SetStateAction<SectionState>>
}) {
  const {
    data,
    sourceIdentity,
    activeSection,
    activeObjectSection,
    sections,
    sectionResults,
    setSectionState,
  } = params
  const deferred = data.deferred_sections
  const sourceRequest = useRef({ evidence: data.source_evidence, vendor: data.vendor })
  const sectionRequests = useRef(new Map<string, AbortController>())
  const prefetchedSections = useRef(new Set<string>())
  const prioritySection = useRef<string | null>(null)
  const activeSectionResult = sectionResults[activeObjectSection]

  useEffect(() => {
    sourceRequest.current = { evidence: data.source_evidence, vendor: data.vendor }
  }, [data.source_evidence, data.source_digest, data.vendor])

  useEffect(() => {
    const requests = sectionRequests.current
    for (const controller of requests.values()) controller.abort()
    requests.clear()
    prefetchedSections.current.clear()
    prioritySection.current = null
    return () => {
      for (const controller of requests.values()) controller.abort()
      requests.clear()
    }
  }, [sourceIdentity, data.vendor])

  useEffect(() => {
    if (!Array.isArray(activeSectionResult)) return
    setSectionState((current) => {
      if (current.sourceIdentity !== sourceIdentity || current.vendor !== data.vendor) return current
      const accessedAt = { ...current.accessedAt, [activeObjectSection]: Date.now() }
      return { ...current, accessedAt }
    })
  }, [activeObjectSection, data.vendor, activeSectionResult, setSectionState, sourceIdentity])

  useEffect(() => {
    if (!deferred || !sourceRequest.current.evidence || !isDeferredVendor(data.vendor)) return
    const start = (key: string, priority: boolean) => {
      if (!canFetchDeferredSection(data.vendor, key) || sectionRequests.current.has(key) || sectionResults[key] !== undefined) return
      const { evidence, vendor } = sourceRequest.current
      if (!evidence || !isDeferredVendor(vendor)) return
      const controller = new AbortController()
      sectionRequests.current.set(key, controller)
      if (priority) prioritySection.current = key
      if (!priority) prefetchedSections.current.add(key)
      void fetchPreviewSection(vendor, evidence, key, { signal: controller.signal }).then(
        ({ rows }) => {
          if (sectionRequests.current.get(key) === controller) sectionRequests.current.delete(key)
          if (prioritySection.current === key) prioritySection.current = null
          if (!controller.signal.aborted) {
            setSectionState((current) => {
              const results = current.sourceIdentity === sourceIdentity && current.vendor === vendor
                ? { ...current.results, [key]: rows }
                : { [key]: rows }
              const accessedAt = current.sourceIdentity === sourceIdentity && current.vendor === vendor
                ? { ...current.accessedAt, [key]: Date.now() }
                : { [key]: Date.now() }
              const cachedKeys = Object.keys(results).filter((item) => Array.isArray(results[item]))
              while (cachedKeys.length > MAX_CACHED_DEFERRED_SECTIONS) {
                const evictable = cachedKeys
                  .filter((item) => item !== key && item !== activeObjectSection)
                  .sort((left, right) => (accessedAt[left] ?? 0) - (accessedAt[right] ?? 0))[0]
                if (!evictable) break
                delete results[evictable]
                delete accessedAt[evictable]
                cachedKeys.splice(cachedKeys.indexOf(evictable), 1)
              }
              return { sourceIdentity, vendor, results, accessedAt }
            })
          }
        },
        (error: unknown) => {
          if (sectionRequests.current.get(key) === controller) sectionRequests.current.delete(key)
          if (prioritySection.current === key) prioritySection.current = null
          if (!controller.signal.aborted) {
            setSectionState((current) => (current.sourceIdentity === sourceIdentity && current.vendor === vendor
              ? { ...current, results: { ...current.results, [key]: error instanceof Error ? error.message : 'Could not load report rows' } }
              : { sourceIdentity, vendor, results: { [key]: error instanceof Error ? error.message : 'Could not load report rows' } }))
          }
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
    if (canFetchDeferredSection(data.vendor, activeObjectSection) && deferred[activeObjectSection] > 0 && sectionResults[activeObjectSection] === undefined) {
      start(activeObjectSection, true)
    }
    const rowCount = sections.reduce((total, section) => total + section.totalRows, 0)
      + Object.values(deferred).reduce((total, count) => total + count, 0)
    if (data.analysis_cached === false || (prioritySection.current && rowCount >= SMALL_REPORT_ROW_LIMIT)) {
      return
    }
    let backgroundCount = [...sectionRequests.current.keys()].filter((key) => key !== prioritySection.current).length
    const activeGroup = sections.find((item) => item.label === activeSection)
    const backgroundOrder = [...(activeGroup?.subsections.map((item) => item.key) ?? []), ...Object.keys(deferred)]
    const backgroundLimit = rowCount < SMALL_REPORT_ROW_LIMIT ? 2
      : rowCount < MEDIUM_REPORT_ROW_LIMIT ? 1
        : 0
    for (const key of backgroundOrder) {
      if (backgroundCount >= backgroundLimit) break
      if ((data.vendor === 'fortigate' || data.vendor === 'palo_alto') &&
          !['addresses', 'source_inventory', 'policies'].includes(key)) continue
      if (!canFetchDeferredSection(data.vendor, key) || key === activeObjectSection || deferred[key] <= 0 || sectionResults[key] !== undefined || sectionRequests.current.has(key) || prefetchedSections.current.has(key)) continue
      start(key, false)
      backgroundCount++
    }
  }, [activeObjectSection, activeSection, sourceIdentity, data.vendor, data.analysis_cached, deferred, sectionResults, sections, setSectionState])
}
