import { detectUploadKind } from '../../features/source/autoDetect.ts'
import { callDesktopIpc, getDesktopFileToken, getDesktopApi } from '../../utils/desktop.ts'
import { getApiTransport, setApiTransport } from './index.ts'
import type { ApiJsonResult, ApiRequest, ApiTransport, ApiTransportResult } from './contracts.ts'

const MAX_INLINE_SOURCE_BYTES = 2 * 1024 * 1024

function jsonResponse(value: unknown, status = 200): ApiJsonResult {
  return { data: value, status, ok: status >= 200 && status < 300,
    headers: new Headers({ 'Content-Type': 'application/json' }) }
}

function failureResponse(error: unknown, status = 400): ApiJsonResult {
  const value: Record<string, unknown> = {
    success: false,
    error: error instanceof Error ? error.message : 'Desktop IPC request failed',
  }
  if (error && typeof error === 'object' && 'code' in error && typeof error.code === 'string') {
    value.error_code = error.code
    if (error.code === 'source_expired') status = 410
  }
  return jsonResponse(value, status)
}

function jsonBody(init: RequestInit): Record<string, unknown> {
  if (typeof init.body !== 'string') return {}
  const value = JSON.parse(init.body) as unknown
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {}
}

function migrationMethod(pathname: string): { method: string; pairId: string; action: string } | null {
  const match = pathname.match(/^\/api\/migration\/([^/]+)\/(.+)$/)
  if (!match) return null
  const pairId = match[1]
  const action = match[2]
  const method = ({
    requirements: 'migration.requirements',
    'design/prepare': 'migration.prepare',
    'design/approve': 'migration.approve',
    build: 'migration.build',
    'decisions/export': 'migration.decisions.export',
    'decisions/import': 'migration.decisions.import',
    proposals: 'migration.proposals',
    'artifact-preview': 'migration.artifact.preview',
    'command-preview': 'migration.command.preview',
    'decisions/approve': 'migration.decisions.approve',
    'interfaces/confirm': 'migration.interfaces.confirm',
    'automation/run': 'migration.automation.run',
    'target-intent/import': 'migration.target-intent.import',
    'target-intent/export': 'migration.target-intent.export',
    'rules/apply': 'migration.rules.apply',
    'mapping/import': 'migration.mapping.import',
  } as Record<string, string>)[action] ?? 'migration.export'
  return { method, pairId, action }
}

const sourceMethods: Record<string, string> = {
  '/api/source/audit': 'diagnostics.audit',
  '/api/source/pm-lookup': 'diagnostics.pm_lookup',
  '/api/source/ssl-to-ipsec': 'diagnostics.ssl_to_ipsec',
  '/api/source/where-used': 'source.where_used',
  '/api/source/exposure-probe': 'source.exposure_probe',
  '/api/source/config-diff': 'source.config_diff',
  '/api/source/sanitize': 'source.sanitize',
  '/api/fortigate/portable-cli': 'source.portable_cli',
  '/api/source/policy-lookup': 'source.policy_lookup',
  '/api/source/route-lookup': 'source.route_lookup',
  '/api/source/packet-trace': 'source.packet_trace',
  '/api/extract/excel': 'source.export_excel',
}

function taskMethod(pathname: string): string | undefined {
  if (pathname === '/api/collection/test') return 'collection.test'
  if (pathname === '/api/collection/collect') return 'collection.collect'
  if (pathname === '/api/source/pm-lookup/export') return 'diagnostics.pm_lookup.export'
  if (pathname === '/api/tsf/health/export') return 'tsf.health.export'
  if (pathname === '/api/tsf/logs/export') return 'tsf.logs.export'
  return sourceMethods[pathname]
}

async function fileReference(file: File): Promise<Record<string, unknown>> {
  const fileToken = getDesktopFileToken(file)
  if (fileToken) return { file_token: fileToken, source_name: file.name }
  if (file.size > MAX_INLINE_SOURCE_BYTES) {
    throw new Error('For files over 2 MB, use the desktop Browse dialog so the file can be passed by token')
  }
  return { file_text: await file.text(), source_name: file.name }
}

function formOptions(form: FormData, key: string): unknown {
  const value = form.get(key)
  if (typeof value !== 'string' || !value) return undefined
  try { return JSON.parse(value) as unknown } catch { return value }
}

function artifactResponse(result: Record<string, unknown>): Response {
  if (typeof result.artifact_token !== 'string') throw new Error('Desktop export did not return an artifact token')
  return new Response(null, {
    status: 200,
    headers: { 'X-Fwmigrate-Artifact-Token': result.artifact_token, 'Content-Type': 'application/octet-stream' },
  })
}

async function runTaskResponse(method: string, params: Record<string, unknown>, signal?: AbortSignal | null, errorStatus = 400): Promise<ApiTransportResult> {
  if (signal?.aborted) throw signal.reason ?? new DOMException('Aborted', 'AbortError')
  try { return jsonResponse(await runDesktopIpcTask(method, params, signal ?? undefined)) }
  catch (error) {
    if (signal?.aborted) throw error
    return failureResponse(error, errorStatus)
  }
}

async function runArtifactDownload(method: string, params: Record<string, unknown>, signal?: AbortSignal | null): Promise<ApiTransportResult> {
  if (signal?.aborted) throw signal.reason ?? new DOMException('Aborted', 'AbortError')
  try { return artifactResponse(await runDesktopIpcTask(method, params, signal ?? undefined)) }
  catch (error) {
    if (signal?.aborted) throw error
    return failureResponse(error)
  }
}

function tsfGetRoute(pathname: string, search: URLSearchParams): { method: string; params: Record<string, unknown> } | null {
  const params = Object.fromEntries(search.entries())
  const fixed: Record<string, string> = {
    '/api/tsf/status': 'tsf.status',
    '/api/tsf/files': 'tsf.files',
    '/api/tsf/tree': 'tsf.tree',
    '/api/tsf/file': 'tsf.file',
    '/api/tsf/file/search': 'tsf.file.search',
    '/api/tsf/search': 'tsf.search',
    '/api/tsf/health': 'tsf.health',
    '/api/tsf/logs/rows': 'tsf.logs.rows',
    '/api/tsf/download': 'tsf.download',
  }
  const method = fixed[pathname]
  if (method) return { method, params }
  const progress = pathname.match(/^\/api\/tsf\/progress\/([^/]+)$/)
  return progress ? { method: 'tsf.progress', params: { job_id: decodeURIComponent(progress[1]) } } : null
}

async function runMigrationRoute(pathname: string, init: RequestInit): Promise<Record<string, unknown>> {
  const route = pathname === '/api/migration/design/prepare'
    ? { method: 'migration.prepare', pairId: 'fortigate_to_palo_alto', action: 'design/prepare' }
    : pathname === '/api/migration/design/approve'
      ? { method: 'migration.approve', pairId: 'fortigate_to_palo_alto', action: 'design/approve' }
      : pathname === '/api/migrate'
        ? { method: 'migration.build', pairId: 'fortigate_to_palo_alto', action: 'build' }
        : pathname === '/api/migration/bundle'
          ? { method: 'migration.export', pairId: 'fortigate_to_palo_alto', action: 'bundle' }
          : migrationMethod(pathname)
  if (!route) throw new Error('Migration route is not supported')
  const body = jsonBody(init)
  const params: Record<string, unknown> = { ...body, pair_id: route.pairId }
  if (route.pairId === 'fortigate_to_palo_alto') {
    const options = body.options && typeof body.options === 'object' && !Array.isArray(body.options)
      ? { ...(body.options as Record<string, unknown>) } : {}
    for (const key of ['workflow_mode', 'draft_overrides', 'conversion_settings', 'reference_role',
      'target_intent', 'service_name_overrides', 'service_names', 'target_device']) {
      if (body[key] !== undefined && options[key] === undefined) options[key] = body[key]
    }
    if (Object.keys(options).length) params.options = options
  }
  const source = body.source
  if (source && typeof source === 'object' && !Array.isArray(source)) {
    const evidence = source as Record<string, unknown>
    if (typeof evidence.source_digest === 'string' && !route.pairId.startsWith('cisco_asa_')) {
      params.source_digest = evidence.source_digest
      if (typeof evidence.source_name === 'string') params.source_name = evidence.source_name
      delete params.source
    }
  }
  const target = body.target_source
  if (target && typeof target === 'object' && !Array.isArray(target)) {
    const evidence = target as Record<string, unknown>
    if (typeof evidence.source_digest === 'string') {
      params.target_source_digest = evidence.source_digest
      if (typeof evidence.source_name === 'string') params.target_source_name = evidence.source_name
      delete params.target_source
    }
  }
  if (body.artifact && typeof body.artifact === 'object' && 'artifact_token' in body.artifact
    && typeof body.artifact.artifact_token === 'string') {
    params.artifact_token = body.artifact.artifact_token
  }
  if (route.method === 'migration.export') params.action = route.action
  return runDesktopIpcTask<Record<string, unknown>>(route.method, params, init.signal ?? undefined)
}

let taskSequence = 0
let legacyTaskApi = false

function newTaskId(): string {
  return globalThis.crypto?.randomUUID?.() ?? `webview-${Date.now().toString(36)}-${(++taskSequence).toString(36)}`
}

export async function runDesktopIpcTask<T>(method: string, params: Record<string, unknown>, signal?: AbortSignal): Promise<T> {
  if (signal?.aborted) throw signal.reason ?? new DOMException('Aborted', 'AbortError')
  if (legacyTaskApi) return runLegacyDesktopIpcTask<T>(method, params, signal)
  const taskId = newTaskId()
  const run = callDesktopIpc<T>('task.run', { task_id: taskId, method, params })
  if (!signal) return run
  let onAbort: (() => void) | undefined
  const aborted = new Promise<never>((_, reject) => {
    onAbort = () => {
      void callDesktopIpc('task.cancel', { task_id: taskId }).catch(() => {})
      reject(signal.reason ?? new DOMException('Aborted', 'AbortError'))
    }
    signal.addEventListener('abort', onAbort, { once: true })
  })
  try {
    return await Promise.race([run, aborted])
  } finally {
    if (onAbort) signal.removeEventListener('abort', onAbort)
  }
}

async function runLegacyDesktopIpcTask<T>(method: string, params: Record<string, unknown>, signal?: AbortSignal): Promise<T> {
  const started = await callDesktopIpc<{ task_id: string }>('task.start', { method, params })
  if (!started?.task_id) throw new Error('Desktop backend did not start the requested task')
  while (true) {
    if (signal?.aborted) {
      void callDesktopIpc('task.cancel', { task_id: started.task_id }).catch(() => {})
      throw signal.reason ?? new DOMException('Aborted', 'AbortError')
    }
    const status = await callDesktopIpc<{
      status: 'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED' | 'TIMED_OUT'
      result?: T
      error?: { code?: string; message?: string }
    }>('task.status', { task_id: started.task_id })
    if (status.status === 'COMPLETED') return status.result as T
    if (status.status === 'FAILED' || status.status === 'TIMED_OUT') {
      throw Object.assign(new Error(status.error?.message || 'Desktop task failed'), { code: status.error?.code })
    }
    if (status.status === 'CANCELLED') throw new DOMException('Aborted', 'AbortError')
    await new Promise((resolve) => setTimeout(resolve, 100))
  }
}

async function previewUpload({ init = {} }: ApiRequest): Promise<ApiTransportResult> {
  const body = init.body
  if (!(body instanceof FormData)) return failureResponse(new Error('A configuration file is required'))
  const selected = body.get('file')
  if (!(selected instanceof File)) return failureResponse(new Error('A configuration file is required'))

  const detected = detectUploadKind(selected.name)
  if (detected === 'unknown' || detected === 'tsf') {
    return failureResponse(new Error('This file type is not supported by desktop IPC yet'), 415)
  }
  const vendor = body.get('source_vendor')
  const params: Record<string, unknown> = {
    vendor: vendor === 'auto' || typeof vendor !== 'string' ? detected : vendor,
    source_name: selected.name,
    defer_details: body.get('defer_details') === 'true',
  }
  const fileToken = getDesktopFileToken(selected)
  if (fileToken) {
    params.file_token = fileToken
  } else {
    if (selected.size > MAX_INLINE_SOURCE_BYTES) {
      return failureResponse(new Error('For files over 2 MB, use the desktop Browse dialog so the file can be passed by token'), 413)
    }
    params.source_text = await selected.text()
  }

  try {
    const preview = await runDesktopIpcTask<Record<string, unknown>>('source.preview', params, init.signal ?? undefined)
    return jsonResponse(preview)
  } catch (error) {
    if (init.signal?.aborted) throw error
    return failureResponse(error, 400)
  }
}

export const ipcTransport: ApiTransport = {
  async request({ path, init = {} }): Promise<ApiTransportResult> {
    const url = new URL(path, 'https://fwmigrate.local')
    const method = (init.method ?? 'GET').toUpperCase()
    if (url.pathname === '/api/migration/pairs' && method === 'GET') {
      try {
        return jsonResponse(await callDesktopIpc('migration.pairs'))
      } catch (error) {
        return failureResponse(error, 503)
      }
    }
    if (url.pathname === '/api/vendors' && method === 'GET') {
      try {
        return jsonResponse(await callDesktopIpc('source.vendors'))
      } catch (error) {
        return failureResponse(error, 503)
      }
    }
    if (url.pathname === '/api/lifecycle' && method === 'GET') {
      try {
        const params: Record<string, unknown> = Object.fromEntries(url.searchParams.entries())
        if (params.exact !== undefined) params.exact = params.exact === 'true'
        return jsonResponse(await runDesktopIpcTask('source.lifecycle', params, init.signal ?? undefined))
      } catch (error) {
        return failureResponse(error)
      }
    }
    if (method === 'POST' && (migrationMethod(url.pathname)
      || ['/api/migrate', '/api/migration/bundle'].includes(url.pathname))) {
      if (init.signal?.aborted) throw init.signal.reason ?? new DOMException('Aborted', 'AbortError')
      try {
        return jsonResponse(await runMigrationRoute(url.pathname, init))
      } catch (error) {
        if (init.signal?.aborted) throw error
        return failureResponse(error)
      }
    }
    if (method === 'POST' && (url.pathname === '/api/collection/test' || url.pathname === '/api/collection/collect')) {
      try {
        const rpc = url.pathname.endsWith('/test') ? 'collection.test' : 'collection.collect'
        return jsonResponse(await runDesktopIpcTask(rpc, jsonBody(init), init.signal ?? undefined))
      } catch (error) {
        return failureResponse(error)
      }
    }
    if (method === 'POST' && url.pathname === '/api/tsf/smart-search') {
      return runTaskResponse('tsf.smart_search', jsonBody(init), init.signal)
    }
    if (method === 'POST' && url.pathname === '/api/tsf/events/search') {
      return runTaskResponse('tsf.events.search', jsonBody(init), init.signal)
    }
    if (method === 'POST' && url.pathname === '/api/tsf/logs/analyze') {
      return runTaskResponse('tsf.logs.analyze', jsonBody(init), init.signal)
    }
    if (url.pathname === '/api/capabilities') {
      try {
        return jsonResponse(await callDesktopIpc('system.capabilities'))
      } catch (error) {
        return failureResponse(error, 503)
      }
    }
    if (url.pathname === '/api/update/check' && method === 'GET') {
      return runTaskResponse('update.check', {}, init.signal, 503)
    }
    if (url.pathname === '/api/update/install' && method === 'POST') {
      return runTaskResponse('update.install', {}, init.signal)
    }
    if (url.pathname === '/api/session/reset' && method === 'POST') {
      try {
        return jsonResponse(await callDesktopIpc('system.reset'))
      } catch (error) {
        return failureResponse(error, 503)
      }
    }
    if (url.pathname === '/api/preview/section' && method === 'POST') {
      if (init.signal?.aborted) throw init.signal.reason ?? new DOMException('Aborted', 'AbortError')
      try {
        const params = typeof init.body === 'string' ? JSON.parse(init.body) as Record<string, unknown> : {}
        return await runTaskResponse('source.preview_section', params, init.signal)
      } catch (error) {
        if (init.signal?.aborted) throw error
        return failureResponse(error, 400)
      }
    }
    const sourceMethod = taskMethod(url.pathname)
    if (sourceMethod && method === 'POST') {
      if (init.signal?.aborted) throw init.signal.reason ?? new DOMException('Aborted', 'AbortError')
      try {
        const params = jsonBody(init)
        if (url.pathname === '/api/extract/excel') {
          params.profile = params.excel_profile ?? 'fast'
        }
        return jsonResponse(await runDesktopIpcTask(sourceMethod, params, init.signal ?? undefined))
      } catch (error) {
        if (init.signal?.aborted) throw error
        return failureResponse(error)
      }
    }
    if ((url.pathname === '/api/chat' || url.pathname === '/api/chat/key') && method === 'GET') {
      try {
        return jsonResponse(await callDesktopIpc(url.pathname === '/api/chat' ? 'chat.state' : 'chat.key'))
      } catch (error) {
        return failureResponse(error)
      }
    }
    if (url.pathname === '/api/chat' && method === 'DELETE') {
      try {
        return jsonResponse(await callDesktopIpc('chat.clear'))
      } catch (error) {
        return failureResponse(error)
      }
    }
    if (url.pathname === '/api/chat/key' && method === 'POST') {
      try {
        return jsonResponse(await callDesktopIpc('chat.key', jsonBody(init)))
      } catch (error) {
        return failureResponse(error)
      }
    }
    if (url.pathname === '/api/chat' && method === 'POST') {
      try {
        return jsonResponse(await runDesktopIpcTask('chat.ask', { payload: jsonBody(init) }, init.signal ?? undefined))
      } catch (error) {
        return failureResponse(error)
      }
    }
    const tsfGet = tsfGetRoute(url.pathname, url.searchParams)
    if (method === 'GET' && tsfGet) {
      if (tsfGet.method === 'tsf.download') {
        return runArtifactDownload(tsfGet.method, tsfGet.params)
      }
      return runTaskResponse(tsfGet.method, tsfGet.params, init.signal)
    }
    const tsfDelete = url.pathname.match(/^\/api\/tsf\/session\/([^/]+)$/)
    if (method === 'DELETE' && tsfDelete) {
      return runTaskResponse('tsf.session.delete', { session_id: decodeURIComponent(tsfDelete[1]) }, init.signal)
    }
    return jsonResponse({ success: false, error: 'This API is not available over desktop IPC yet' }, 501)
  },
  async upload(request): Promise<ApiTransportResult> {
    const pathname = new URL(request.path, 'https://fwmigrate.local').pathname
    if (pathname === '/api/preview') {
      return previewUpload(request)
    }
    const form = request.init?.body
    if (!(form instanceof FormData)) return failureResponse(new Error('An uploaded file is required'))
    const file = form.get(pathname === '/api/source/config-diff' ? 'compare_file' : 'file')
    if (!(file instanceof File)) return failureResponse(new Error('An uploaded file is required'))
    try {
      if (pathname === '/api/tsf/upload') {
        const token = getDesktopFileToken(file)
        if (!token) throw new Error('Use the desktop Browse dialog to select a TSF archive')
        return jsonResponse(await callDesktopIpc('tsf.upload', { file_token: token }))
      }
      if (pathname === '/api/tsf/logs/analyze') {
        const token = getDesktopFileToken(file)
        if (!token) throw new Error('Use the desktop Browse dialog to select a diagnostic log')
        return jsonResponse(await runDesktopIpcTask('tsf.logs.analyze', {
          file_token: token, session_id: String(form.get('session_id') || ''),
        }, request.init?.signal ?? undefined))
      }
      if (pathname === '/api/collection/snapshot/import') {
        const ref = await fileReference(file)
        const result = await runDesktopIpcTask<Record<string, unknown>>('collection.snapshot.import', {
          ...(ref.file_token ? { file_token: ref.file_token } : { snapshot_json: ref.file_text }),
        }, request.init?.signal ?? undefined)
        return jsonResponse(result)
      }
      if (pathname === '/api/source/sanitize' || pathname === '/api/fortigate/portable-cli') {
        const ref = await fileReference(file)
        const params: Record<string, unknown> = {
          source_vendor: String(form.get('source_vendor') || form.get('vendor') || 'fortigate'),
          ...ref,
        }
        for (const key of ['mode', 'shift_private_ips', 'mask_comments', 'custom_keywords', 'secret_mode',
          'strip_vdom_wrapper', 'categories', 'vdoms', 'interface_map']) {
          const value = formOptions(form, key)
          if (value !== undefined) params[key] = value
        }
        const rpc = pathname === '/api/source/sanitize' ? 'source.sanitize' : 'source.portable_cli'
        return jsonResponse(await runDesktopIpcTask(rpc, params, request.init?.signal ?? undefined))
      }
      if (pathname === '/api/source/config-diff') {
        const ref = await fileReference(file)
        const rawSource = form.get('source')
        const params: Record<string, unknown> = {
          source_vendor: String(form.get('source_vendor') || ''),
          source_name: String(form.get('source_name') || ''),
          ...(typeof form.get('source_digest') === 'string' ? { source_digest: form.get('source_digest') } : {}),
          ...(typeof rawSource === 'string' && rawSource ? { source: JSON.parse(rawSource) } : {}),
          ...(ref.file_token ? { comparison_file_token: ref.file_token } : { comparison_text: ref.file_text }),
          comparison_name: ref.source_name,
        }
        return jsonResponse(await runDesktopIpcTask('source.config_diff', params, request.init?.signal ?? undefined))
      }
      return jsonResponse({ success: false, error: 'This upload is not available over desktop IPC yet' }, 501)
    } catch (error) {
      if (request.init?.signal?.aborted) throw error
      return failureResponse(error)
    }
  },
  async download(request): Promise<ApiTransportResult> {
    const url = new URL(request.path, 'https://fwmigrate.local')
    if (url.pathname.startsWith('/api/migration/')) {
      try { return artifactResponse(await runMigrationRoute(url.pathname, request.init ?? {})) }
      catch (error) { return failureResponse(error) }
    }
    const method = taskMethod(url.pathname)
    if (method) return runArtifactDownload(method, jsonBody(request.init ?? {}), request.init?.signal)
    return jsonResponse({ success: false, error: 'This download is not available over desktop IPC yet' }, 501)
  },
  async cancel(taskId) {
    if (!taskId) return
    await callDesktopIpc('task.cancel', { task_id: taskId })
  },
}

export function blockDesktopHttpFallback(): void {
  const unavailable = async (): Promise<never> => {
    throw new Error('Desktop backend is not ready')
  }
  setApiTransport({ request: unavailable, upload: unavailable, download: unavailable })
}

export async function activateDesktopIpcTransport(handshake?: { protocol_version: number; features: string[] }): Promise<boolean> {
  if (!getDesktopApi()?.ipc_call || !handshake) return false
  try {
    if (handshake.protocol_version !== 1) return false
    const features = handshake.features ?? []
    if (!features.includes('desktop.task_run.v1') && !features.includes('desktop.frontend_api.v1')) return false
    legacyTaskApi = !features.includes('desktop.task_run.v1')
    setApiTransport(ipcTransport)
    return true
  } catch {
    return false
  }
}

export async function activateDesktopIpcTransportFromNative(): Promise<boolean> {
  const ready = getDesktopApi()?.backend_ready
  if (!ready) throw new Error('Desktop backend readiness is unavailable.')
  return activateDesktopIpcTransport(await ready())
}

export function isDesktopIpcTransportActive(): boolean {
  return getApiTransport() === ipcTransport
}
