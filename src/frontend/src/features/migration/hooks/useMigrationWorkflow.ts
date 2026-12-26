import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import { saveBlobWithFallback } from '../../../platform/desktop/files'
import type { MigrationPairOption, SourcePreviewData } from '../../source/types'
import type { UnifiedConversionResult, UnifiedMatchField, UnifiedPreparedState } from '../adapters/contracts'
import { availableMigrationPairs, executeUnifiedConversion, prepareUnifiedMigration, previewReviewItems } from '../adapters/registry'
import { loadMigrationPairs } from '../pairApi'

interface UseMigrationWorkflowParams {
  preview: SourcePreviewData
  sourceEvidence: SourceEvidence
  sourceKey: string
  onSidebarSlotChange?: (slot: { content: ReactNode; widthPx?: number | null } | null) => void
  onResetFilters?: () => void
  onResetResults?: () => void
}

/** Compare exactly the nonempty values submitted to the planner, independent of key order. */
export function migrationValuesKey(values: Record<string, string>): string {
  return JSON.stringify(Object.entries(values).map(([key, value]) => [key, value.trim()])
    .filter(([, value]) => value).sort(([a], [b]) => a.localeCompare(b)))
}

/** Bind generated output to the same reviewed inputs and category selection. */
export function migrationResultKey(sourceKey: string, pairId: string, valuesKey: string, categories?: string[]): string {
  return JSON.stringify([sourceKey, pairId, valuesKey, categories === undefined ? null : [...new Set(categories)].sort()])
}

export function useMigrationWorkflow({
  preview, sourceEvidence, sourceKey, onResetFilters, onResetResults,
}: UseMigrationWorkflowParams) {
  const [serverPairs, setServerPairs] = useState<MigrationPairOption[] | null>(null)
  const [catalogError, setCatalogError] = useState<string | null>(null)
  const [catalogAttempt, setCatalogAttempt] = useState(0)
  useEffect(() => {
    let active = true
    void loadMigrationPairs(import.meta.env.VITE_BROWSER_RUNTIME === '1').then((pairs) => {
      if (active) {
        setCatalogError(null)
        setServerPairs(pairs)
      }
    }).catch((cause: unknown) => {
      if (active) setCatalogError(cause instanceof Error ? cause.message : 'Could not load migration targets')
    })
    return () => { active = false }
  }, [catalogAttempt])
  const availablePairs = useMemo(() => availableMigrationPairs(serverPairs ?? [], preview.vendor), [serverPairs, preview.vendor])
  const [selectedPairId, setSelectedPairId] = useState('')
  const activePairId = availablePairs.some((item) => item.id === selectedPairId) ? selectedPairId : (availablePairs[0]?.id ?? '')
  const activeMeta = availablePairs.find((item) => item.id === activePairId) ?? null

  const [matchValues, setMatchValues] = useState<Record<string, string>>({})
  const [initialAutoValues, setInitialAutoValues] = useState<Record<string, string>>({})
  const [selectedCategories, setSelectedCategories] = useState<string[] | undefined>(undefined)
  const [prepared, setPrepared] = useState<UnifiedPreparedState | null>(null)
  const [preparedInputKey, setPreparedInputKey] = useState<string | null>(null)
  const [retainedResult, setRetainedResult] = useState<{ key: string; result: UnifiedConversionResult } | null>(null)
  const [phase, setPhase] = useState<'idle' | 'preparing' | 'matching' | 'converting' | 'done'>('idle')
  const [error, setError] = useState<string | null>(null)
  const [downloadingId, setDownloadingId] = useState<string | null>(null)
  const [showScopeBreakdown, setShowScopeBreakdown] = useState(false)
  const [copiedOutput, setCopiedOutput] = useState(false)
  const [destination, setDestination] = useState<{ pairId: string; sourceKey: string; source: SourceEvidence; metadata?: DestinationEvidence['metadata']; values?: Record<string, string> } | null>(null)
  const activeDestination = destination?.pairId === activePairId && destination.sourceKey === sourceKey ? destination : null
  const targetSource = activeDestination?.source ?? null
  const targetMetadata = activeDestination?.metadata ?? null
  const requestSeq = useRef(0)
  const currentValuesKey = useMemo(() => migrationValuesKey(matchValues), [matchValues])
  const reviewCurrent = prepared?.pairId === activePairId && preparedInputKey !== null && preparedInputKey === currentValuesKey
  const busy = phase === 'preparing' || phase === 'converting'
  const resultKey = migrationResultKey(sourceKey, activePairId, currentValuesKey, selectedCategories)
  const result = reviewCurrent && retainedResult?.key === resultKey ? retainedResult.result : null
  const resultCurrent = Boolean(result && (result.expiresAt === undefined || Date.now() < result.expiresAt * 1000))

  const handleSelectPair = useCallback((pairId: string) => {
    if (pairId === activePairId) return
    ++requestSeq.current
    setSelectedPairId(pairId)
    setDestination(null)
    setPrepared(null)
    setPreparedInputKey(null)
    setRetainedResult(null)
    setPhase('preparing')
    onResetFilters?.()
  }, [activePairId, onResetFilters])

  function handleTargetSource(source: SourceEvidence | null, metadata?: DestinationEvidence['metadata'], values?: Record<string, string>) {
    ++requestSeq.current
    setDestination(source ? { pairId: activePairId, sourceKey, source, metadata, values } : null)
    setPrepared(null)
    setPreparedInputKey(null)
    setRetainedResult(null)
    setPhase('preparing')
  }

  const runPrepare = useCallback(async (
    pairId: string, values: Record<string, string>, retainedFields: UnifiedMatchField[] = [],
  ) => {
    const seq = ++requestSeq.current
    setError(null)
    setRetainedResult(null)
    setPreparedInputKey(null)
    // A stale raw draft is not reusable for approval. Release it before the
    // next browser-local preparation, while retaining editable mapping inputs.
    if (import.meta.env.VITE_BROWSER_RUNTIME === '1') setPrepared(null)
    setCopiedOutput(false)
    onResetResults?.()
    setPhase('preparing')
    try {
      let input = { ...values }
      const fieldsByKey = new Map(retainedFields.map((field) => [field.key, field]))
      // Incorporate suggested defaults into the actual backend draft before approval.
      // Bound retries when new dependent requirements appear.
      for (let attempt = 0; attempt < 3; attempt += 1) {
        const browserRuntime = import.meta.env.VITE_BROWSER_RUNTIME === '1'
        const draft = await prepareUnifiedMigration(pairId, sourceEvidence, input, targetSource, targetMetadata, !browserRuntime)
        if (seq !== requestSeq.current) return
        const merged = { ...input }
        for (const field of draft.fields) {
          fieldsByKey.set(field.key, field)
          if (!merged[field.key]?.trim() && field.value.trim()) merged[field.key] = field.value
        }
        const inputKey = migrationValuesKey(input)
        const sameInputs = migrationValuesKey(merged) === inputKey
        if (!sameInputs && attempt < 2) { input = merged; continue }
        const currentKeys = new Set(draft.fields.map((field) => field.key))
        const fields = [...fieldsByKey.values()].filter((field) => currentKeys.has(field.key) || (Boolean(merged[field.key]?.trim()) && (field.autoSuggest !== false || field.key === 'source_vdom')))
        // Normalize only the final review; retain all planner and validation passes.
        const reviewItems = draft.reviewItems ?? previewReviewItems(pairId, draft.raw)
        setPrepared({ ...draft, fields, reviewItems })
        const selectable = new Set(reviewItems.filter((item) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(item.disposition)).map((item) => item.category))
        setSelectedCategories((previous) => previous?.filter((category) => selectable.has(category)))
        setPreparedInputKey(inputKey)
        setMatchValues(merged)
        setInitialAutoValues((previous) => ({ ...Object.fromEntries(fields.map((f) => [f.key, f.value.trim()])), ...previous }))
        setPhase('matching')
        return
      }
    } catch (cause) {
      if (seq !== requestSeq.current) return
      setError(cause instanceof Error ? cause.message : 'Conversion preparation failed')
      setPhase('matching')
    }
  }, [sourceEvidence, targetSource, targetMetadata, onResetResults])

  useEffect(() => {
    if (!activePairId) return
    let active = true
    const seqRef = requestSeq
    const seed = activeDestination?.values ?? {}
    queueMicrotask(() => {
      if (!active) return
      setMatchValues(seed)
      setInitialAutoValues(seed)
      setPrepared(null)
      setPreparedInputKey(null)
      setRetainedResult(null)
      setShowScopeBreakdown(false)
      setSelectedCategories(undefined)
      void runPrepare(activePairId, seed)
    })
    return () => { active = false; ++seqRef.current }
    // Source, pair and target evidence are the identity of a migration session.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activePairId, sourceKey, activeDestination])

  async function handleConvertClick() {
    if (!activePairId || busy) return
    if (!prepared || !reviewCurrent) {
      await runPrepare(activePairId, matchValues, prepared?.fields)
      return
    }
    if (prepared.fields.some((field) => field.required !== false && !matchValues[field.key]?.trim()) || selectedCategories?.length === 0) return
    if (result && (result.expiresAt === undefined || Date.now() < result.expiresAt * 1000)) {
      setError(null)
      setPhase('done')
      return
    }
    const seq = ++requestSeq.current
    setPhase('converting')
    setError(null)
    setRetainedResult(null)
    try {
      const converted = await executeUnifiedConversion(activePairId, sourceEvidence, prepared, matchValues, targetSource, targetMetadata, selectedCategories)
      if (seq !== requestSeq.current) return
      setRetainedResult({ key: resultKey, result: converted })
      setPhase('done')
    } catch (cause) {
      if (seq !== requestSeq.current) return
      setError(cause instanceof Error ? cause.message : 'Conversion export failed')
      setPhase('matching')
    }
  }

  async function handleDownload(item: UnifiedConversionResult['downloads'][number]) {
    const seq = requestSeq.current
    setDownloadingId(item.id)
    setError(null)
    try {
      const blob = await item.download()
      // Downloads are explicit user actions; finish saving even if the workspace changes.
      await saveBlobWithFallback(blob, item.filename)
    } catch (cause) {
      if (seq === requestSeq.current) setError(cause instanceof Error ? cause.message : 'Download failed')
    } finally { setDownloadingId(null) }
  }

  async function handleCopyPreview(text: string) {
    try {
      if (!navigator.clipboard) return
      await navigator.clipboard.writeText(text)
      setCopiedOutput(true)
      window.setTimeout(() => setCopiedOutput(false), 2000)
    } catch { /* Clipboard may be unavailable in restricted contexts. */ }
  }

  return {
    availablePairs, activePairId, activeMeta, matchValues, setMatchValues, initialAutoValues,
    prepared, result, phase, setPhase, error, downloadingId, showScopeBreakdown, setShowScopeBreakdown,
    copiedOutput, handleSelectPair, handleConvertClick, handleDownload, handleCopyPreview,
    catalogLoading: serverPairs === null && !catalogError, catalogError,
    retryCatalog: () => setCatalogAttempt((n) => n + 1),
    reviewCurrent, resultCurrent, targetSource, handleTargetSource, selectedCategories, setSelectedCategories,
  }
}
