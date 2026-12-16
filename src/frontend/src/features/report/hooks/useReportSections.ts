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
  sizes?: Record<string, number>
}

const SECTION_CACHE_BYTES = 100 * 1024 * 1024
const PREFETCH_DELAY_MS = 500
const PREFETCH_ROW_LIMIT = 20_000
const PREFETCH_QUEUE = ['addresses', 'policies', 'address_groups']

function scheduleIdlePrefetch(start: () => void): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined
  let idle: number | undefined
  let stopped = false
  const browser = typeof window !== 'undefined' ? window : undefined
  const page = typeof document !== 'undefined' ? document : undefined
  const activity = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'visibilitychange'] as const
  const cancelPending = () => {
    clearTimeout(timer)
    if (idle !== undefined) browser?.cancelIdleCallback?.(idle)
    idle = undefined
  }
  const cleanup = () => {
    stopped = true
    cancelPending()
    for (const event of activity) page?.removeEventListener(event, schedule)
  }
  const run = () => {
    if (stopped || page?.hidden) return
    cleanup()
    start()
  }
  function schedule() {
    cancelPending()
    if (stopped || page?.hidden) return
    timer = setTimeout(() => {
      if (browser?.requestIdleCallback) idle = browser.requestIdleCallback(run)
      else run()
    }, PREFETCH_DELAY_MS)
  }
  for (const event of activity) page?.addEventListener(event, schedule, { passive: true })
  schedule()
  return cleanup
}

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
  _overviewTab: 'summary' | 'packet_trace' | 'config_diff',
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
      const sizes = { ...current.sizes }
      delete sizes[key]
      return { ...current, results, sizes }
    })
  }

  return {
    sourceIdentity,
    deferred,
    sectionResults,
    sectionCacheBytes: sectionState.sourceIdentity === sourceIdentity && sectionState.vendor === data.vendor
      ? Object.values(sectionState.sizes ?? {}).reduce((sum, value) => sum + value, 0) : 0,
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
  overviewTab?: 'summary' | 'packet_trace' | 'config_diff'
  sectionCacheBytes?: number
  sectionResults: Record<string, Finding[] | string>
  setSectionState: Dispatch<SetStateAction<SectionState>>
}) {
  const {
    data,
    sourceIdentity,
    activeSection,
    activeObjectSection,
    overviewTab = 'summary',
    sectionCacheBytes = 0,
    sectionResults,
    setSectionState,
  } = params
  const deferred = data.deferred_sections
  const sourceRequest = useRef({ evidence: data.source_evidence, vendor: data.vendor })
  const sectionRequests = useRef(new Map<string, AbortController>())
  const prefetchedSections = useRef(new Set<string>())
  const prioritySection = useRef<string | null>(null)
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
    prefetchedSections.current.clear()
    prioritySection.current = null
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
    if (!deferred || !sourceRequest.current.evidence || !isDeferredVendor(data.vendor)) return
    const start = (key: string, priority: boolean) => {
      if (!canFetchDeferredSection(data.vendor, key) || sectionRequests.current.has(key) || sectionResults[key] !== undefined) return
      const { evidence, vendor } = sourceRequest.current
      if (!evidence || !isDeferredVendor(vendor)) return
      const controller = new AbortController()
      sectionRequests.current.set(key, controller)
      if (priority) prioritySection.current = key
      else prefetchedSections.current.add(key)
      void fetchPreviewSection(vendor, evidence, key, { signal: controller.signal, prefetch: !priority }).then(
        ({ rows }) => {
          if (controller.signal.aborted) return
          const size = estimateSectionBytes(rows)
          setSectionState((current) => {
            if (current.sourceIdentity !== sourceIdentity || current.vendor !== vendor) return current
            const active = activeKey.current
            const sizes = { ...current.sizes }
            const results = { ...current.results }
            const accessedAt = { ...current.accessedAt }
            let total = Object.values(sizes).reduce((sum, value) => sum + value, 0)
            // Speculation never displaces an already visited section.
            if (!priority && active !== key && total + size > SECTION_CACHE_BYTES) return current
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
            results[key] = rows
            sizes[key] = size
            accessedAt[key] = Date.now()
            return { sourceIdentity, vendor, results, accessedAt, sizes }
          })
        },
        (error: unknown) => {
          // A skipped or failed speculative request must not become a foreground error.
          // The next render can issue a normal request if the user opened that section.
          if (controller.signal.aborted || !priority) return
          setSectionState((current) => current.sourceIdentity === sourceIdentity && current.vendor === vendor
            ? { ...current, results: { ...current.results, [key]: error instanceof Error ? error.message : 'Could not load report rows' } }
            : current)
        },
      ).finally(() => {
        if (sectionRequests.current.get(key) !== controller) return
        sectionRequests.current.delete(key)
        if (prioritySection.current === key) prioritySection.current = null
        if (!controller.signal.aborted) setRequestRevision(value => value + 1)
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
    if (data.analysis_cached === false || activeSection !== 'Overview' || overviewTab !== 'summary' || sectionRequests.current.size || sectionCacheBytes >= SECTION_CACHE_BYTES * 0.9) return
    const key = PREFETCH_QUEUE.find(item => canFetchDeferredSection(data.vendor, item)
      && deferred[item] > 0 && deferred[item] <= PREFETCH_ROW_LIMIT
      && sectionResults[item] === undefined && !prefetchedSections.current.has(item))
    if (!key) return
    // After the committed overview, wait for a quiet period and an idle browser slot.
    return scheduleIdlePrefetch(() => {
      if (!sectionRequests.current.size) start(key, false)
    })
  }, [activeObjectSection, activeSection, overviewTab, sourceIdentity, data.vendor, data.analysis_cached, deferred, sectionResults, sectionCacheBytes, setSectionState, requestRevision])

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
