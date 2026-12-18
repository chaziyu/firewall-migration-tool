import type { ExportDownload } from '../../platform/desktop/transfers'
import { apiFetch, postBlob, postForm, postJson, RequestError } from '../../api/client'
import { browserArchiveRuntime, mountBrowserArchive } from '../source/browserArchive'
import type {
  TsfEventsSearchResponse,
  TsfFileResponse,
  TsfFileSearchResponse,
  TsfHealthResponse,
  TsfLogAnalyzeResponse,
  TsfLogRowsResponse,
  TsfProgressResponse,
  TsfSearchResponse,
  TsfSmartSearchResponse,
  TsfStatusResponse,
  TsfTreeResponse,
  TsfUploadResponse,
} from './types'

async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(path, { method: 'GET', signal })
  let data: unknown
  try {
    data = await response.json()
  } catch {
    throw new RequestError(null, response.status)
  }
  if (!response.ok || (typeof data === 'object' && data !== null && (data as Record<string, unknown>).success === false && !('is_binary' in data))) {
    throw new RequestError(data, response.status)
  }
  return data as T
}

export function uploadTsfArchive(file: File, signal?: AbortSignal): Promise<TsfUploadResponse> {
  if (browserArchiveRuntime) return mountBrowserArchive<TsfUploadResponse>(file, 'tsf', signal)
  const form = new FormData()
  form.append('file', file)
  return postForm<TsfUploadResponse>('/api/tsf/upload', form)
}

export function fetchTsfProgress(jobId: string, signal?: AbortSignal): Promise<TsfProgressResponse> {
  return getJson<TsfProgressResponse>(`/api/tsf/progress/${encodeURIComponent(jobId)}`, signal)
}

export function fetchTsfStatus(sessionId: string, signal?: AbortSignal): Promise<TsfStatusResponse> {
  return getJson<TsfStatusResponse>(`/api/tsf/status?session_id=${encodeURIComponent(sessionId)}`, signal)
}

export function fetchTsfFileList(sessionId: string, signal?: AbortSignal): Promise<{ success: boolean; files: string[]; total: number }> {
  return getJson<{ success: boolean; files: string[]; total: number }>(`/api/tsf/files?session_id=${encodeURIComponent(sessionId)}`, signal)
}

export function fetchTsfTree(sessionId: string, path = '', signal?: AbortSignal): Promise<TsfTreeResponse> {
  return getJson<TsfTreeResponse>(
    `/api/tsf/tree?session_id=${encodeURIComponent(sessionId)}&path=${encodeURIComponent(path)}`,
    signal,
  )
}

export function fetchTsfFile(
  sessionId: string,
  path: string,
  page = 0,
  jumpLine = 0,
  signal?: AbortSignal,
): Promise<TsfFileResponse> {
  const params = new URLSearchParams({
    session_id: sessionId,
    path,
    page: String(page),
    jump_line: String(jumpLine),
  })
  return getJson<TsfFileResponse>(`/api/tsf/file?${params.toString()}`, signal)
}

export function searchInsideTsfFile(
  sessionId: string,
  path: string,
  query: string,
  maxMatches = 200,
  signal?: AbortSignal,
): Promise<TsfFileSearchResponse> {
  const params = new URLSearchParams({
    session_id: sessionId,
    path,
    q: query,
    max_matches: String(maxMatches),
  })
  return getJson<TsfFileSearchResponse>(`/api/tsf/file/search?${params.toString()}`, signal)
}

export function searchTsf(
  sessionId: string,
  mode: 'filename' | 'content',
  query: string,
  signal?: AbortSignal,
): Promise<TsfSearchResponse> {
  const params = new URLSearchParams({
    session_id: sessionId,
    mode,
    q: query,
  })
  return getJson<TsfSearchResponse>(`/api/tsf/search?${params.toString()}`, signal)
}

export function runTsfSmartSearch(
  sessionId: string,
  params: {
    query: string
    mode: string
    scope: string
    path_filter: string
    context: number
  },
): Promise<TsfSmartSearchResponse> {
  return postJson<TsfSmartSearchResponse>('/api/tsf/smart-search', {
    session_id: sessionId,
    ...params,
  })
}

export function fetchTsfHealth(sessionId: string, signal?: AbortSignal): Promise<TsfHealthResponse> {
  return getJson<TsfHealthResponse>(`/api/tsf/health?session_id=${encodeURIComponent(sessionId)}`, signal)
}

export function exportTsfHealthReport(
  sessionId: string,
  format: 'excel' | 'word' | 'pdf',
  customer: string,
): Promise<ExportDownload> {
  return postBlob('/api/tsf/health/export', { session_id: sessionId, format, customer }, { requireNonEmpty: true })
}

export function searchTsfEvents(
  sessionId: string,
  pathFilter: string,
  query: string,
): Promise<TsfEventsSearchResponse> {
  return postJson<TsfEventsSearchResponse>('/api/tsf/events/search', {
    session_id: sessionId,
    path_filter: pathFilter,
    query,
  })
}

export function analyzeTsfLogFile(sessionId: string, relPath: string): Promise<TsfLogAnalyzeResponse> {
  return postJson<TsfLogAnalyzeResponse>('/api/tsf/logs/analyze', {
    session_id: sessionId,
    rel_path: relPath,
  })
}

export function analyzeUploadedDiagnosticFile(file: File, sessionId = ''): Promise<TsfLogAnalyzeResponse> {
  const form = new FormData()
  form.append('file', file)
  if (sessionId) form.append('session_id', sessionId)
  return postForm<TsfLogAnalyzeResponse>('/api/tsf/logs/analyze', form)
}

export function fetchTsfLogRows(
  scanId: string,
  params: {
    view: 'timeline' | 'raw'
    page: number
    pageSize?: number
    categories?: string[]
    levels?: string[]
    query?: string
  },
): Promise<TsfLogRowsResponse> {
  const sp = new URLSearchParams({
    scan_id: scanId,
    view: params.view,
    page: String(params.page),
  })
  if (params.pageSize) sp.set('page_size', String(params.pageSize))
  if (params.categories !== undefined) sp.set('categories', params.categories.join(','))
  if (params.levels !== undefined) sp.set('levels', params.levels.join(','))
  if (params.query) sp.set('q', params.query)
  return getJson<TsfLogRowsResponse>(`/api/tsf/logs/rows?${sp.toString()}`)
}

export function exportTsfLogReport(
  scanId: string,
  format: 'excel' | 'word' | 'pdf',
  customer: string,
  filters: { categories?: string[]; levels?: string[]; query?: string },
): Promise<ExportDownload> {
  return postBlob(
    '/api/tsf/logs/export',
    { scan_id: scanId, format, customer, ...filters },
    { requireNonEmpty: true },
  )
}

export async function downloadTsfFile(sessionId: string, path: string): Promise<Blob> {
  const params = new URLSearchParams({ session_id: sessionId, path })
  const response = await apiFetch(`/api/tsf/download?${params.toString()}`, { method: 'GET' })
  if (!response.ok) {
    let data: unknown
    try {
      data = await response.json()
    } catch {
      data = null
    }
    throw new RequestError(data, response.status)
  }
  return response.blob()
}

export async function deleteTsfSession(sessionId: string): Promise<void> {
  await apiFetch(`/api/tsf/session/${encodeURIComponent(sessionId)}`, { method: 'DELETE' })
}
