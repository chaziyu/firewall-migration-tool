import { apiFetch, RequestError } from '../../api/client'

export const browserArchiveRuntime = import.meta.env.VITE_BROWSER_RUNTIME === '1'
export const BROWSER_TSF_BYTES = 512 * 1024 ** 2
export const BROWSER_FMC_BYTES = 2 * 1024 ** 3

export async function mountBrowserArchive<T>(file: File, kind: 'tsf' | 'fmc', signal?: AbortSignal): Promise<T> {
  const response = await apiFetch('/api/browser-archive/mount?kind=' + kind, {
    method: 'POST', body: file, signal,
  })
  const data = await response.json().catch(() => null)
  if (!response.ok || !data || data.success === false) throw new RequestError(data, response.status)
  return data as T
}
