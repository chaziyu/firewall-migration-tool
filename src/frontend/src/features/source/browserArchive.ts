import { apiFetch, RequestError } from '../../api/client'

export const browserArchiveRuntime = import.meta.env.VITE_BROWSER_RUNTIME === '1'

export async function mountBrowserArchive<T>(file: File, kind: 'tsf' | 'fmc', signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(kind === 'fmc' ? '/api/fmc-backup/upload' : '/api/tsf/upload', {
    method: 'POST', body: file, signal, headers: { 'Content-Type': 'application/octet-stream' },
  })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data || data.success === false) throw new RequestError(data, response.status)
  return data as T
}
