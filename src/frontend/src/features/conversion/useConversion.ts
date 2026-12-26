/** Unified state hook for offline conversion. */

import { useCallback, useEffect, useState } from 'react'
import {
  deleteConversion,
  exportConversion,
  listConversionPairs,
  patchConversion,
  startConversion,
} from './conversionApi'
import type { ConversionPair, ConversionResult, ConversionScope } from './types'

interface UseConversionOptions {
  sourceVendor: string
  sourceId?: string
  sourceDigest?: string
  sourceName?: string
}

export function useConversion({ sourceVendor, sourceId, sourceDigest, sourceName }: UseConversionOptions) {
  const [pairs, setPairs] = useState<ConversionPair[]>([])
  const [loadedVendor, setLoadedVendor] = useState<string | null>(null)
  const pairsLoading = loadedVendor !== sourceVendor
  const [selectedPair, setSelectedPair] = useState<string>('')
  const [scope, setScope] = useState<ConversionScope>('full')
  const [result, setResult] = useState<ConversionResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [exporting, setExporting] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    listConversionPairs(sourceVendor)
      .then((list) => {
        if (!active) return
        setPairs(list)
        if (list.length > 0) {
          setSelectedPair((prev) => (list.some((p) => p.pair_id === prev) ? prev : list[0].pair_id))
        }
      })
      .catch((err) => {
        if (!active) return
        setError(err instanceof Error ? err.message : 'Unable to load conversion pairs.')
      })
      .finally(() => {
        if (active) setLoadedVendor(sourceVendor)
      })
    return () => {
      active = false
    }
  }, [sourceVendor])

  const activePair = pairs.find((p) => p.pair_id === selectedPair) ?? null

  const runConvert = useCallback(async () => {
    if (!selectedPair) return
    setBusy(true)
    setError(null)
    try {
      const next = await startConversion({
        source_id: sourceId,
        source_digest: sourceDigest,
        source_name: sourceName,
        pair: selectedPair,
        scope,
      })
      setResult(next)
      if (result && result.conversion_id !== next.conversion_id) void deleteConversion(result.conversion_id).catch(() => {})
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Conversion failed.')
    } finally {
      setBusy(false)
    }
  }, [selectedPair, scope, sourceId, sourceDigest, sourceName, result])

  const updateMappings = useCallback(
    async (changedMappings: Record<string, unknown>) => {
      if (!result || Object.keys(changedMappings).length === 0) return false
      setBusy(true)
      setError(null)
      try {
        const next = await patchConversion(result.conversion_id, {
          revision: result.revision,
          mappings: changedMappings,
        })
        setResult(next)
        return true
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to update mappings.')
        return false
      } finally {
        setBusy(false)
      }
    },
    [result],
  )

  const updateScope = useCallback(
    async (nextScope: ConversionScope) => {
      if (!result || result.pair !== selectedPair) { setScope(nextScope); return }
      setBusy(true)
      setError(null)
      try {
        const next = await patchConversion(result.conversion_id, {
          revision: result.revision,
          scope: nextScope,
        })
        setResult(next)
        setScope(nextScope)
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to change scope.')
      } finally {
        setBusy(false)
      }
    },
    [result, selectedPair],
  )

  const downloadExport = useCallback(
    async (format: 'commands' | 'bundle' | 'report') => {
      if (!result) return
      setExporting(format)
      setError(null)
      try {
        const { blob, filename } = await exportConversion(result.conversion_id, result.revision, format)
        const url = URL.createObjectURL(blob)
        const anchor = document.createElement('a')
        anchor.href = url
        anchor.download = filename
        document.body.appendChild(anchor)
        anchor.click()
        anchor.remove()
        URL.revokeObjectURL(url)
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Export failed.')
      } finally {
        setExporting(null)
      }
    },
    [result],
  )

  return {
    pairs,
    pairsLoading,
    activePair,
    selectedPair,
    setSelectedPair,
    scope,
    updateScope,
    result,
    busy,
    exporting,
    error,
    runConvert,
    updateMappings,
    downloadExport,
  }
}
