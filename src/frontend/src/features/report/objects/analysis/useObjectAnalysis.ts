import { useEffect, useState } from 'react'
import { fetchObjectAnalysis } from '../../../source/sourceApi'
import type { Context, Mode, Query, Response } from './types'

export function useObjectAnalysis<M extends Mode>({ vendor, sourceEvidence }: Context, mode: M, query: Query, active = true) {
  const [retry, setRetry] = useState(0)
  const key = JSON.stringify([mode, query, retry])
  const [state, setState] = useState<{ key: string; source: typeof sourceEvidence; data?: Response<M>; error?: string }>()
  const current = state?.key === key && state.source === sourceEvidence ? state : undefined
  useEffect(() => {
    if (!active || current) return
    const controller = new AbortController()
    const { signal } = controller
    const timer = setTimeout(() => {
      const options: Query = JSON.parse(key)[1]
      fetchObjectAnalysis(vendor, sourceEvidence, mode, { ...options, signal }).then(data => {
        if (!signal.aborted) setState({ key, source: sourceEvidence, data })
      }).catch(error => {
        if (!signal.aborted) setState({ key, source: sourceEvidence, error: error.message || 'Analysis failed.' })
      })
    }, 150)
    return () => { clearTimeout(timer); controller.abort() }
  }, [active, current, key, mode, sourceEvidence, vendor])
  return { data: current?.data, error: current?.error, retry: () => setRetry(n => n + 1) }
}
