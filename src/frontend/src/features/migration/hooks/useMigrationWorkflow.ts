import { type ReactNode, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { saveBlobWithFallback } from '../../../platform/desktop/files'
import type { SourcePreviewData } from '../../source/types'
import {
  UNIFIED_PAIR_CATALOG,
  type UnifiedConversionResult,
  type UnifiedPreparedState,
} from '../adapters/contracts'
import { executeUnifiedConversion, prepareUnifiedMigration } from '../adapters/registry'

interface UseMigrationWorkflowParams {
  preview: SourcePreviewData
  sourceEvidence: SourceEvidence
  sourceKey: string
  onSidebarSlotChange?: (slot: { content: ReactNode; widthPx?: number | null } | null) => void
  onResetFilters?: () => void
  onResetResults?: () => void
}

export function useMigrationWorkflow({
  preview,
  sourceEvidence,
  sourceKey,
  onResetFilters,
  onResetResults,
}: UseMigrationWorkflowParams) {
  const availablePairs = useMemo(
    () => UNIFIED_PAIR_CATALOG.filter((item) => item.sourceVendor === preview.vendor),
    [preview.vendor],
  )
  const [selectedPairId, setSelectedPairId] = useState<string>(() => availablePairs[0]?.id ?? '')
  const activePairId = availablePairs.some((item) => item.id === selectedPairId)
    ? selectedPairId
    : (availablePairs[0]?.id ?? '')
  const activeMeta = availablePairs.find((item) => item.id === activePairId) ?? null

  const [matchValues, setMatchValues] = useState<Record<string, string>>({})
  const [initialAutoValues, setInitialAutoValues] = useState<Record<string, string>>({})
  const [prepared, setPrepared] = useState<UnifiedPreparedState | null>(null)
  const [result, setResult] = useState<UnifiedConversionResult | null>(null)
  const [phase, setPhase] = useState<'idle' | 'preparing' | 'matching' | 'converting' | 'done'>('idle')
  const [error, setError] = useState<string | null>(null)
  const [downloadingId, setDownloadingId] = useState<string | null>(null)
  const [showScopeBreakdown, setShowScopeBreakdown] = useState(false)
  const [copiedOutput, setCopiedOutput] = useState(false)

  const requestSeq = useRef(0)

  const handleSelectPair = useCallback((pairId: string) => {
    if (pairId === activePairId) return
    setSelectedPairId(pairId)
    setMatchValues({})
    setInitialAutoValues({})
    setPrepared(null)
    setResult(null)
    setShowScopeBreakdown(false)
    onResetFilters?.()
  }, [activePairId, onResetFilters])

  const runPrepareAndMaybeConvert = useCallback(async (
    pairId: string,
    values: Record<string, string>,
    forceConvert = false,
  ) => {
    const seq = ++requestSeq.current
    setError(null)
    setResult(null)
    setCopiedOutput(false)
    onResetResults?.()
    setPhase('preparing')
    try {
      const nextPrepared = await prepareUnifiedMigration(pairId, sourceEvidence, values)
      if (seq !== requestSeq.current) return
      setPrepared(nextPrepared)

      const mergedValues: Record<string, string> = { ...values }
      const baselineValues: Record<string, string> = {}
      for (const field of nextPrepared.fields) {
        if (!mergedValues[field.key]?.trim() && field.value.trim()) {
          mergedValues[field.key] = field.value
        }
        baselineValues[field.key] = field.value.trim()
      }
      setMatchValues(mergedValues)
      if (!forceConvert) {
        setInitialAutoValues(baselineValues)
      }

      if (nextPrepared.fields.length === 0 || forceConvert) {
        if (nextPrepared.fields.some((field) => !mergedValues[field.key]?.trim())) {
          setPhase('matching')
          return
        }
        setPhase('converting')
        const converted = await executeUnifiedConversion(pairId, sourceEvidence, nextPrepared, mergedValues)
        if (seq !== requestSeq.current) return
        setResult(converted)
        setPhase('done')
      } else {
        setPhase('matching')
      }
    } catch (cause) {
      if (seq !== requestSeq.current) return
      setError(cause instanceof Error ? cause.message : 'Conversion preparation failed')
      setPhase(prepared ? 'matching' : 'idle')
    }
  }, [sourceEvidence, prepared, onResetResults])

  useEffect(() => {
    if (!activePairId) return
    let active = true
    queueMicrotask(() => {
      if (active) void runPrepareAndMaybeConvert(activePairId, {})
    })
    return () => { active = false }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activePairId, sourceKey])

  async function handleConvertClick() {
    if (!activePairId) return
    await runPrepareAndMaybeConvert(activePairId, matchValues, true)
  }

  async function handleDownload(item: UnifiedConversionResult['downloads'][number]) {
    setDownloadingId(item.id)
    setError(null)
    try {
      const blob = await item.download()
      await saveBlobWithFallback(blob, item.filename)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Download failed')
    } finally {
      setDownloadingId(null)
    }
  }

  async function handleCopyPreview(text: string) {
    try {
      await navigator.clipboard?.writeText(text)
      setCopiedOutput(true)
      window.setTimeout(() => setCopiedOutput(false), 2000)
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  }

  return {
    availablePairs,
    activePairId,
    activeMeta,
    matchValues,
    setMatchValues,
    initialAutoValues,
    prepared,
    result,
    phase,
    setPhase,
    error,
    downloadingId,
    showScopeBreakdown,
    setShowScopeBreakdown,
    copiedOutput,
    handleSelectPair,
    handleConvertClick,
    handleDownload,
    handleCopyPreview,
  }
}
