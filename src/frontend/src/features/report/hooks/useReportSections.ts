import { useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from 'react'
import type {
  LifecycleCardData,
  OverviewAssessment,
  PmChecklistResponse,
  SecurityAuditResponse,
  SourcePreviewData,
  SslToIpsecResponse,
} from '../../source/types'
import { fetchOverviewAssessment, fetchPreviewSection, fetchSecurityAudit, getEvidenceIdentity } from '../../source/sourceApi'
import { normalizeSectionRows, reportSections } from '../presentation/sectionGrouping'
import { isLifecycleCardData } from '../presentation/systemOverview'
import { asRecord, asRows } from '../reportFormatting'
import { canFetchDeferredSection, isDeferredVendor, type Finding } from '../types'

type SectionState = {
  sourceIdentity?: string
  vendor?: string
  results: Record<string, Finding[] | string>
  accessedAt?: Record<string, number>
  sizes?: Record<string, number>
}

const SECTION_CACHE_BYTES = 100 * 1024 * 1024
// Estimate parsed JSON ownership once, without allocating a serialized copy.
// This is an approximate cache budget, not a JavaScript heap limit.
export function estimateSectionBytes(rows: Finding[]): number {
  const pending: unknown[] = [rows]
  let bytes = 0
  while (pending.length && bytes <= SECTION_CACHE_BYTES) {
    const value = pending.pop()
    if (typeof value === 'string') bytes += 24 + value.length * 2
    else if (Array.isArray(value)) {
      bytes += 32 + value.length * 8
      for (const item of value) pending.push(item)
    } else if (value && typeof value === 'object') {
      bytes += 48
      for (const [key, item] of Object.entries(value)) {
        bytes += 32 + key.length * 2
        pending.push(item)
      }
    } else bytes += 8
  }
  return bytes
}

export function useReportSections(
  data: SourcePreviewData,
  activeSection: string,
  overviewTab: string = 'summary',
) {
  const sourceIdentity = getEvidenceIdentity(data.source_evidence, data.source_digest, data.evidence_id ?? null)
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

  const sections = useMemo(() => reportSections(asRecord(data.sections), sectionResults, data.vendor, deferred),
    [data.sections, sectionResults, data.vendor, deferred])
  const summary = asRecord(data.summary)
  const validationRows = useMemo(() => asRows(sectionsData.validation), [sectionsData.validation])

  const supportsSecurityAudit = (data.vendor === 'fortigate' || data.vendor === 'palo_alto' || data.vendor === 'cisco_asa' || data.vendor === 'juniper_srx') && Boolean(data.source_evidence)
  const supportsDiagnosticTools = (data.vendor === 'fortigate' || data.vendor === 'palo_alto' || data.vendor === 'cisco_asa') && Boolean(data.source_evidence)
  const supportsPmLookup = supportsDiagnosticTools || (data.vendor === 'juniper_srx' && Boolean(data.source_evidence))
  const supportsJuniperRouteLookup = (data.vendor === 'juniper_srx' || data.vendor === 'checkpoint') && Boolean(data.source_evidence)
  const supportsJuniperConfigDiff = data.vendor === 'juniper_srx' && Boolean(data.source_evidence)

  const [overviewRevision, setOverviewRevision] = useState(0)
  const [overviewState, setOverviewState] = useState<{
    identity: string
    vendor: string
    revision: number
    data: OverviewAssessment | null
    error: string | null
  } | null>(null)
  const matchingOverview = overviewState?.identity === sourceIdentity
    && overviewState.vendor === data.vendor && overviewState.revision === overviewRevision
    ? overviewState : null
  const overviewActive = supportsSecurityAudit && activeSection === 'Overview' && overviewTab === 'summary'
  useEffect(() => {
    if (!overviewActive || matchingOverview || !data.vendor || !data.source_evidence) return
    const vendor = data.vendor
    const evidence = data.source_evidence
    const controller = new AbortController()
    void fetchOverviewAssessment(vendor, evidence, { signal: controller.signal, evidenceId: data.evidence_id }).then(
      result => {
        if (!controller.signal.aborted) setOverviewState({ identity: sourceIdentity, vendor, revision: overviewRevision, data: result, error: null })
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setOverviewState({ identity: sourceIdentity, vendor, revision: overviewRevision, data: null,
          error: error instanceof Error ? error.message : 'Overview assessment failed' })
      },
    )
    return () => controller.abort()
  }, [overviewActive, matchingOverview, sourceIdentity, data.vendor, data.source_evidence, data.evidence_id, overviewRevision])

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

  useEffect(() => {
    if (!supportsSecurityAudit || !data.source_evidence || !data.vendor || auditRequest.current || activeSection !== 'Security Audit') return
    const vendor = data.vendor
    const evidence = data.source_evidence
    const digest = data.source_digest
    const controller = new AbortController()
    auditRequest.current = controller
    void fetchSecurityAudit(vendor, evidence, { signal: controller.signal }).then(
      (result) => {
        if (!controller.signal.aborted) setAuditState({ vendor, sourceEvidence: evidence, digest, data: result, error: null })
      },
      (err: unknown) => {
        if (controller.signal.aborted) return
        auditRequest.current = null
        setAuditState({ vendor, sourceEvidence: evidence, digest, data: null, error: err instanceof Error ? err.message : 'Security audit failed' })
      },
    )
  }, [supportsSecurityAudit, activeSection, data.vendor, data.source_evidence, data.source_digest])

  const matchingAuditState =
    supportsSecurityAudit && data.source_evidence && auditState
    && auditState.vendor === data.vendor && auditState.sourceEvidence === data.source_evidence
    && auditState.digest === data.source_digest
      ? auditState
      : null
  const auditData = matchingAuditState?.data ?? null
  const auditLoading = activeSection === 'Security Audit' && supportsSecurityAudit && Boolean(data.source_evidence) && !matchingAuditState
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
      const sizes = { ...current.sizes }
      delete sizes[key]
      return { ...current, results, sizes }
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
    overviewData: matchingOverview?.data ?? null,
    overviewLoading: overviewActive && !matchingOverview,
    overviewError: matchingOverview?.error ?? null,
    retryOverview: () => setOverviewRevision(n => n + 1),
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
  skipActive?: boolean
  sections: ReturnType<typeof reportSections>
  sectionResults: Record<string, Finding[] | string>
  setSectionState: Dispatch<SetStateAction<SectionState>>
}) {
  const {
    data,
    sourceIdentity,
    activeSection,
    activeObjectSection,
    skipActive = false,
    sectionResults,
    setSectionState,
  } = params
  const deferred = data.deferred_sections
  const sourceRequest = useRef({ evidence: data.source_evidence, vendor: data.vendor })
  const sectionRequests = useRef(new Map<string, AbortController>())
  const activeKey = useRef(activeObjectSection)
  const [requestRevision, setRequestRevision] = useState(0)
  const activeSectionResult = sectionResults[activeObjectSection]

  useEffect(() => { activeKey.current = activeObjectSection }, [activeObjectSection])

  useEffect(() => {
    sourceRequest.current = { evidence: data.source_evidence, vendor: data.vendor }
  }, [data.source_evidence, data.source_digest, data.vendor])

  useEffect(() => {
    const requests = sectionRequests.current
    for (const controller of requests.values()) controller.abort()
    requests.clear()
    setSectionState({ sourceIdentity, vendor: data.vendor, results: {}, sizes: {}, accessedAt: {} })
    return () => {
      for (const controller of requests.values()) controller.abort()
      requests.clear()
    }
  }, [sourceIdentity, data.vendor, setSectionState])

  useEffect(() => {
    if (!Array.isArray(activeSectionResult)) return
    setSectionState((current) => {
      if (current.sourceIdentity !== sourceIdentity || current.vendor !== data.vendor) return current
      const accessedAt = { ...current.accessedAt, [activeObjectSection]: Date.now() }
      return { ...current, accessedAt }
    })
  }, [activeObjectSection, data.vendor, activeSectionResult, setSectionState, sourceIdentity])

  useEffect(() => {
    if (skipActive || !deferred || !sourceRequest.current.evidence || !isDeferredVendor(data.vendor)) return
    const start = (key: string) => {
      if (sectionRequests.current.size >= 2 || !canFetchDeferredSection(data.vendor, key) || sectionRequests.current.has(key) || sectionResults[key] !== undefined) return
      const { evidence, vendor } = sourceRequest.current
      if (!evidence || !isDeferredVendor(vendor)) return
      const controller = new AbortController()
      sectionRequests.current.set(key, controller)
      void fetchPreviewSection(vendor, evidence, key, { signal: controller.signal, evidenceId: data.evidence_id }).then(
        ({ rows }) => {
          if (controller.signal.aborted) return
          const canonical = normalizeSectionRows(key, rows)
          const size = estimateSectionBytes(canonical)
          setSectionState((current) => {
            if (current.sourceIdentity !== sourceIdentity || current.vendor !== vendor) return current
            const active = activeKey.current
            const sizes = { ...current.sizes }
            const results = { ...current.results }
            const accessedAt = { ...current.accessedAt }
            let total = Object.values(sizes).reduce((sum, value) => sum + value, 0)
            for (const victim of Object.keys(sizes).filter(item => item !== active && item !== key)
              .sort((left, right) => (accessedAt[left] ?? 0) - (accessedAt[right] ?? 0))) {
              if (total + size <= SECTION_CACHE_BYTES) break
              total -= sizes[victim]
              delete sizes[victim]
              delete results[victim]
              delete accessedAt[victim]
            }
            // A large active section may be displayed transiently, not retained on navigation.
            if (active !== key && total + size > SECTION_CACHE_BYTES) return current
            results[key] = canonical
            sizes[key] = size
            accessedAt[key] = Date.now()
            return { sourceIdentity, vendor, results, accessedAt, sizes }
          })
        },
        (error: unknown) => {
          if (controller.signal.aborted) return
          setSectionState((current) => current.sourceIdentity === sourceIdentity && current.vendor === vendor
            ? { ...current, results: { ...current.results, [key]: error instanceof Error ? error.message : 'Could not load report rows' } }
            : current)
        },
      ).finally(() => {
        if (sectionRequests.current.get(key) !== controller) return
        sectionRequests.current.delete(key)
        if (!controller.signal.aborted) setRequestRevision(value => value + 1)
      })
    }
    if (activeSection !== 'Overview' && activeSection !== 'Security Audit' && canFetchDeferredSection(data.vendor, activeObjectSection) && deferred[activeObjectSection] > 0 && sectionResults[activeObjectSection] === undefined) {
      start(activeObjectSection)
    }
  }, [activeObjectSection, activeSection, sourceIdentity, data.vendor, data.evidence_id, deferred, sectionResults, setSectionState, requestRevision, skipActive])

  useEffect(() => {
    setSectionState(current => {
      if (current.sourceIdentity !== sourceIdentity || current.vendor !== data.vendor || !current.sizes) return current
      const results = { ...current.results }
      const sizes = { ...current.sizes }
      const accessedAt = { ...current.accessedAt }
      let changed = false
      for (const key of Object.keys(sizes)) {
        if (key === activeObjectSection || sizes[key] <= SECTION_CACHE_BYTES) continue
        delete sizes[key]
        delete results[key]
        delete accessedAt[key]
        changed = true
      }
      return changed ? { ...current, results, sizes, accessedAt } : current
    })
  }, [activeObjectSection, sourceIdentity, data.vendor, setSectionState])

}
