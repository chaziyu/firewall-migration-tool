import { useEffect, useState } from 'react'
import type { SourceEvidence } from '../../../storage/workspaceTypes'

type Vendor = 'fortigate' | 'palo_alto'
type Loader<T> = (vendor: Vendor, source: SourceEvidence, section: string, id: string, signal: AbortSignal) => Promise<T>
type Result<T> = {
  source: SourceEvidence; vendor: Vendor; section: string; id: string; attempt: number
  data?: T; error?: string
}

/** One selected-record request; never admit stale evidence from another source or section. */
export function useRelationshipEvidence<T>(enabled: boolean, vendor: Vendor, source: SourceEvidence | null | undefined, section: string, id: string, load: Loader<T>) {
  const [attempt, setAttempt] = useState(0)
  const [result, setResult] = useState<Result<T>>()
  const current = result && result.source === source && result.vendor === vendor && result.section === section && result.id === id && result.attempt === attempt ? result : undefined
  useEffect(() => {
    if (!enabled || !source || !id || current) return
    const controller = new AbortController()
    load(vendor, source, section, id, controller.signal).then(data => {
      if (!controller.signal.aborted) setResult({ source, vendor, section, id, attempt, data })
    }).catch(error => {
      if (!controller.signal.aborted) setResult({ source, vendor, section, id, attempt, error: error instanceof Error ? error.message : 'Relationship request failed.' })
    })
    return () => controller.abort()
  }, [enabled, vendor, source, section, id, current, attempt, load])
  return { data: current?.data, error: current?.error, loading: enabled && !!source && !!id && !current, retry: () => setAttempt(n => n + 1) }
}
