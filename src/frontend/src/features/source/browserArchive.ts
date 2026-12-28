import { apiFetch, RequestError } from '../../api/client'

export const browserArchiveRuntime = import.meta.env.VITE_BROWSER_RUNTIME === '1'

let progressSequence = 0

// The bridge echoes this token only for the matching pending worker request.
export async function withBrowserArchiveProgress<T>(
  progress: ((stage: string, fraction: number | null) => void) | undefined,
  run: (headers: Record<string, string>) => Promise<T>,
): Promise<T> {
  if (!progress) return run({})
  const token = String(++progressSequence)
  const listener = (event: Event) => {
    const detail = (event as CustomEvent<{ token?: string; stage: string; fraction: number | null }>).detail
    if (detail.token === token) progress(detail.stage, detail.fraction)
  }
  addEventListener('fwmigrate-archive-progress', listener)
  try { return await run({ 'X-FMC-Progress-Request': token }) }
  finally { removeEventListener('fwmigrate-archive-progress', listener) }
}

export async function mountBrowserArchive<T>(file: File, kind: 'tsf' | 'fmc', signal?: AbortSignal,
  headers: Record<string, string> = {}): Promise<T> {
  const response = await apiFetch(kind === 'fmc' ? '/api/fmc-backup/upload' : '/api/tsf/upload', {
    method: 'POST', body: file, signal, headers: { 'Content-Type': 'application/octet-stream', ...headers },
  })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data || data.success === false) throw new RequestError(data, response.status)
  return data as T
}
