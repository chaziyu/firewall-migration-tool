import { getDesktopApi } from '../../platform/desktop/bridge'
import type { ExportDownload } from '../../platform/desktop/transfers'
import { apiFetch, postBlob, postForm, postJson, RequestError } from '../../api/client'
import { browserArchiveRuntime, mountBrowserArchive } from '../source/browserArchive'
import type {
  TsfEventsSearchResponse,
  TsfEventFilters,
  TsfFileResponse,
  TsfFileSearchResponse,
  TsfHealthResponse,
  TsfOverviewResponse,
  TsfTimelineResponse,
  TsfScenarioKind,
  TsfScenarioResponse,
  TsfLogAnalyzeResponse,
  TsfLogWindow,
  TsfLogRowsResponse,
  TsfProgressResponse,
  TsfSearchResponse,
  TsfSmartSearchResponse,
  TsfStatusResponse,
  TsfTreeResponse,
  TsfUploadResponse,
} from './types'

export async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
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

export async function uploadTsfArchive(file: File, signal?: AbortSignal): Promise<TsfUploadResponse> {
  if (browserArchiveRuntime) return mountBrowserArchive<TsfUploadResponse>(file, 'tsf', signal)
  const register = getDesktopApi()?.register_archive
  if (register) {
    const token = await register(file, 'tsf')
    if (signal?.aborted) throw new DOMException('Cancelled', 'AbortError')
    if (token) {
      // A registration can be consumed only once. Never replay it on HTTP 429.
      const response = await fetch('/api/tsf/open-local', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ file_token: token }), signal,
      })
      const data = await response.json().catch(() => null)
      if (!response.ok || data?.success !== true || !data.job_id) throw new RequestError(data, response.status)
      return data as TsfUploadResponse
    }
  }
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

export function investigateTsfNetwork(
  sessionId: string, request: import('./types').TsfNetworkRequest, signal?: AbortSignal,
): Promise<import('./types').TsfNetworkResponse> {
  return postJson('/api/tsf/network/investigate', { session_id: sessionId, ...request }, signal)
}

export function fetchTsfOverview(sessionId: string, signal?: AbortSignal, inspect = false): Promise<TsfOverviewResponse> {
  return getJson<TsfOverviewResponse>(`/api/tsf/overview?session_id=${encodeURIComponent(sessionId)}&inspect=${inspect ? '1' : '0'}`, signal)
}

export function checkTsfLogCoverage(sessionId: string, continuation?: string, signal?: AbortSignal) {
  return postJson<import('./types').TsfSourceLogCoverage>('/api/tsf/coverage', { session_id: sessionId, continuation }, signal)
}

export function fetchTsfTimeline(sessionId: string, filters: { categories: string[]; start: string; end: string;
  continuation?: string; source?: string },
  signal?: AbortSignal): Promise<TsfTimelineResponse> {
  return postJson<TsfTimelineResponse>('/api/tsf/timeline', { session_id: sessionId, ...filters }, signal)
}

export function fetchTsfScenario(sessionId: string, kind: TsfScenarioKind, filters: Record<string, string>,
  start: string, end: string, signal?: AbortSignal, scan?: { continuation?: string; source?: string }): Promise<TsfScenarioResponse> {
  return postJson<TsfScenarioResponse>('/api/tsf/scenario', { session_id: sessionId, kind, filters, start, end, ...scan }, signal)
}

export function exportTsfHealthReport(
  sessionId: string,
  format: 'excel' | 'word' | 'pdf',
  customer: string,
): Promise<ExportDownload> {
  return postBlob('/api/tsf/health/export', { session_id: sessionId, format, customer }, { requireNonEmpty: true })
}

export type TsfTacFormat = 'text' | 'excel' | 'word' | 'pdf'
export type TsfTacContent = 'bundle' | 'selected_evidence' | 'investigation_timeline'
export type TsfEvidenceReference = { file: string; line: number; end_line?: number }
export type TsfEvidencePreflight = {
  complete: boolean; bytes: number; lines: number
  counts: { verified: number; partial: number; unavailable: number; pending: number }
}
export function preflightTsfEvidence(sessionId: string, evidence: TsfEvidenceReference[], signal?: AbortSignal) {
  return postJson<TsfEvidencePreflight>('/api/tsf/tac/preflight', { session_id: sessionId, evidence }, signal)
}
export function exportTsfTacReport(sessionId: string, report: {
  format: TsfTacFormat
  content?: TsfTacContent
  description: string
  findings: string
  steps: string
  start: string
  end: string
  evidence: TsfEvidenceReference[]
}, signal?: AbortSignal): Promise<ExportDownload> {
  const types = {
    text: 'text/plain',
    excel: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
    word: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    pdf: 'application/pdf',
  }
  return postBlob('/api/tsf/tac/export', { session_id: sessionId, ...report }, {
    requireNonEmpty: true, contentTypes: [types[report.format]], signal,
  })
}

export function searchTsfEvents(
  sessionId: string,
  pathFilter: string,
  query: string,
  filters?: TsfEventFilters,
  signal?: AbortSignal,
): Promise<TsfEventsSearchResponse> {
  return postJson<TsfEventsSearchResponse>('/api/tsf/events/search', {
    session_id: sessionId,
    path_filter: pathFilter,
    query,
    ...filters,
  }, signal)
}

export function analyzeTsfLogFile(
  sessionId: string, relPath: string, window?: TsfLogWindow, cursor?: string,
): Promise<TsfLogAnalyzeResponse> {
  return postJson<TsfLogAnalyzeResponse>('/api/tsf/logs/analyze', {
    session_id: sessionId,
    rel_path: relPath,
    ...window,
    ...(cursor ? { cursor } : {}),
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
  format: 'text' | 'excel' | 'word' | 'pdf',
  customer: string,
  filters: { categories?: string[]; levels?: string[]; query?: string; content?: TsfDiagnosticContent },
): Promise<ExportDownload> {
  return postBlob(
    '/api/tsf/logs/export',
    { scan_id: scanId, format, customer, ...filters },
    { requireNonEmpty: true },
  )
}

export type TsfDiagnosticContent = 'findings' | 'events' | 'groups' | 'timeline'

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
