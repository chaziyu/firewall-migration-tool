import { useEffect, useRef, useState } from 'react'

type ScanPage = {
  continuation?: string | null
  progress?: { sources: number; remaining: number; bytes: number; complete: boolean; omitted: number }
}
type LoadPage<T> = (continuation: string | undefined, signal: AbortSignal) => Promise<T>
type MergePage<T> = (previous: T, page: T) => T

export function useTsfScan<T extends ScanPage>() {
  const [result, setResult] = useState<T | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [bytes, setBytes] = useState(0)
  const [cancelled, setCancelled] = useState(false)
  const request = useRef<AbortController | null>(null)
  const applied = useRef<{ load: LoadPage<T>; ready: (page: T) => boolean; cursor?: string; merge?: MergePage<T> } | null>(null)
  useEffect(() => () => request.current?.abort(), [])

  async function execute(load: LoadPage<T>, ready: (page: T) => boolean, cursor?: string, merge?: MergePage<T>) {
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    setLoading(true)
    setCancelled(false)
    setError('')
    setBytes(0)
    if (!cursor) setResult(null)
    let scanned = 0
    try {
      do {
        const page = await load(cursor, controller.signal)
        if (controller.signal.aborted) return
        scanned += page.progress?.bytes ?? 0
        setBytes(scanned)
        setResult(previous => previous && merge ? merge(previous, page) : page)
        cursor = page.continuation ?? undefined
        applied.current = { load, ready, cursor, merge }
        if (!cursor || ready(page)) break
      } while (!controller.signal.aborted)
    } catch (cause) {
      if (!controller.signal.aborted) setError(cause instanceof Error ? cause.message : 'Scan failed.')
    } finally {
      if (request.current === controller) { request.current = null; setLoading(false) }
    }
  }

  function cancel() {
    request.current?.abort()
    request.current = null
    setLoading(false)
    setCancelled(true)
  }

  function continueScan() {
    const current = applied.current
    if (current?.cursor) void execute(current.load, current.ready, current.cursor, current.merge)
  }

  return { result, loading, error, bytes, cancelled, cancel, continueScan,
    scan: (load: LoadPage<T>, ready: (page: T) => boolean, merge?: MergePage<T>) => void execute(load, ready, undefined, merge) }
}
