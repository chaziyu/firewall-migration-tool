/** Source-scoped state for offline conversion. */
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { saveBlobWithFallback } from '../../platform/desktop/files'
import { discardTransfer } from '../../platform/desktop/transfers'
import {
  ConversionRequestError, deleteConversion, exportConversion, getConversionResult, listConversionPairs,
  patchConversion, startConversion,
} from './conversionApi'
import type { ConversionPair, ConversionResult } from './types'

interface UseConversionOptions {
  sourceVendor: string
  sourceId?: string
  sourceDigest?: string
  sourceName?: string
  enabled: boolean
}

export function useConversion({ sourceVendor, sourceId, sourceDigest, sourceName, enabled }: UseConversionOptions) {
  const [pairState, setPairState] = useState<{ vendor: string; pairs: ConversionPair[] } | null>(null)
  const [selection, setSelection] = useState<{ source: string; pair: string } | null>(null)
  const [result, setResult] = useState<ConversionResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [exporting, setExporting] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)
  const retained = useRef<ConversionResult | null>(null)
  const retainedSource = useRef('')
  const requests = useRef(new Map<string, Promise<ConversionResult>>())
  const pairRequests = useRef(new Map<string, Promise<ConversionPair[]>>())
  const mounted = useRef(false)
  const source = JSON.stringify([sourceVendor, sourceId, sourceDigest])
  const pairs = pairState?.vendor === sourceVendor ? pairState.pairs : []
  const selectedPair = selection?.source === source ? selection.pair : pairs.length === 1 ? pairs[0].pair_id : ''
  const key = JSON.stringify([source, selectedPair])
  const currentKey = useRef(key)
  useLayoutEffect(() => { currentKey.current = key }, [key])

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      queueMicrotask(() => {
        if (mounted.current) return
        if (retained.current) void deleteConversion(retained.current.conversion_id).catch(() => {})
        retained.current = null
      })
    }
  }, [])

  useEffect(() => {
    if (!enabled || pairState?.vendor === sourceVendor) return
    let active = true
    let request = pairRequests.current.get(sourceVendor)
    if (!request) {
      request = listConversionPairs(sourceVendor)
      pairRequests.current.set(sourceVendor, request)
      void request.finally(() => pairRequests.current.delete(sourceVendor)).catch(() => {})
    }
    request.then(list => {
      if (active) setPairState({ vendor: sourceVendor, pairs: list })
    }).catch(err => {
      if (active) setError(err instanceof Error ? err.message : 'Unable to load conversion targets.')
    })
    return () => { active = false }
  }, [enabled, sourceVendor, pairState?.vendor, attempt])

  useEffect(() => {
    let active = true
    queueMicrotask(() => {
      if (!active) return
      if (retained.current && retainedSource.current !== source) {
        void deleteConversion(retained.current.conversion_id).catch(() => {})
        retained.current = null
        setResult(null)
      }
      setError(null)
      setBusy(requests.current.has(currentKey.current))
    })
    return () => { active = false }
  }, [source])

  useEffect(() => {
    if (!enabled || !selectedPair || pairState?.vendor !== sourceVendor || !(sourceId || sourceDigest)) return
    if (retained.current?.pair === selectedPair && retained.current.source_id === (sourceId || sourceDigest)) return
    let request = requests.current.get(key)
    if (!request) {
      setBusy(true)
      setError(null)
      request = startConversion({ source_id: sourceId, source_digest: sourceDigest, source_name: sourceName,
        pair: selectedPair, scope: 'full' })
      requests.current.set(key, request)
      const owned = request
      void owned.then(next => {
        if (!mounted.current || currentKey.current !== key) {
          void deleteConversion(next.conversion_id).catch(() => {})
          return
        }
        const previous = retained.current
        retained.current = next
        retainedSource.current = source
        setResult(next)
        if (previous && previous.conversion_id !== next.conversion_id) void deleteConversion(previous.conversion_id).catch(() => {})
      }).catch(err => {
        if (mounted.current && currentKey.current === key) setError(err instanceof Error ? err.message : 'Conversion failed.')
      }).finally(() => {
        requests.current.delete(key)
        if (mounted.current && currentKey.current === key) setBusy(false)
      })
    }
  }, [enabled, selectedPair, pairState?.vendor, sourceVendor, sourceId, sourceDigest, sourceName, source, key, attempt])

  const setSelectedPair = useCallback((pair: string) => {
    if (retained.current) void deleteConversion(retained.current.conversion_id).catch(() => {})
    retained.current = null
    setResult(null)
    setBusy(false)
    setError(null)
    setSelection({ source, pair })
  }, [source])

  const failed = useCallback((err: unknown, fallback: string) => {
    if (!mounted.current) return
    if (err instanceof ConversionRequestError && (err.status === 404 || err.status === 409)) {
      if (retained.current) void deleteConversion(retained.current.conversion_id).catch(() => {})
      retained.current = null
      setResult(null)
      setError('Conversion expired or changed. Retry conversion.')
    } else setError(err instanceof Error ? err.message : fallback)
  }, [])

  const retry = useCallback(() => {
    setError(null)
    if (retained.current) void deleteConversion(retained.current.conversion_id).catch(() => {})
    retained.current = null
    setResult(null)
    setAttempt(value => value + 1)
  }, [])

  const updateMappings = useCallback(async (changed: Record<string, unknown>) => {
    const current = retained.current
    const updateKey = currentKey.current
    if (!current || !Object.keys(changed).length) return false
    setBusy(true)
    setError(null)
    try {
      const next = await patchConversion(current.conversion_id, { revision: current.revision, options: changed })
      if (!mounted.current || currentKey.current !== updateKey || retained.current !== current) return false
      retained.current = next
      setResult(next)
      return true
    } catch (err) {
      if (currentKey.current === updateKey) failed(err, 'Failed to update mappings.')
      return false
    } finally {
      if (mounted.current && currentKey.current === updateKey) setBusy(false)
    }
  }, [failed])

  const downloadExport = useCallback(async (format: 'commands' | 'bundle' | 'report') => {
    const current = retained.current
    if (!current) return
    setExporting(format)
    setError(null)
    try {
      const { blob, filename } = await exportConversion(current.conversion_id, current.revision, format)
      if (!mounted.current || retained.current !== current) {
        if ('token' in blob) await discardTransfer(blob.token)
        return
      }
      await saveBlobWithFallback(blob, filename)
    } catch (err) {
      if (retained.current === current) failed(err, 'Export failed.')
    } finally {
      if (mounted.current) setExporting(null)
    }
  }, [failed])

  // Verify a retained session when returning to the workspace.
  useEffect(() => {
    if (!enabled) return
    const current = retained.current
    if (!current || current.pair !== selectedPair || current.source_id !== (sourceId || sourceDigest)) return
    let active = true
    getConversionResult(current.conversion_id).then(next => {
      if (active && retained.current === current && next.revision !== current.revision) {
        retained.current = next
        setResult(next)
      }
    }).catch(err => { if (active && retained.current === current) failed(err, 'Conversion unavailable.') })
    return () => { active = false }
  }, [enabled, selectedPair, sourceId, sourceDigest, failed])

  return {
    pairs, pairsLoading: pairState?.vendor !== sourceVendor && !error, selectedPair, setSelectedPair,
    result: result?.pair === selectedPair && result.source_id === (sourceId || sourceDigest)
      && (!sourceDigest || result.source_digest === sourceDigest) ? result : null,
    busy, exporting, error, retry, updateMappings, downloadExport, onOutputError: failed,
  }
}

export type ConversionController = ReturnType<typeof useConversion>
