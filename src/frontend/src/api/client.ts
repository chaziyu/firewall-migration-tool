import { getDesktopApi } from '../platform/desktop/bridge.ts'
import { discardTransfer, readDesktopArtifact, type ExportDownload } from '../platform/desktop/transfers.ts'
import { markStartupMilestone } from '../utils/startupTelemetry.js'
import {
  isApiRecord,
  type MigrationPostOptions,
  type PostBlobOptions,
  type SourceNamed,
} from './contracts.ts'
import { isSourceExpiredError, RequestError } from './errors.ts'
import { computeRetryDelayMs, MAX_429_RETRIES, sleepWithSignal } from './requestPolicy.ts'

export { isSourceExpiredError, RequestError } from './errors.ts'
export type { ApiSuccessEnvelope, MigrationPostOptions, PostBlobOptions, SourceNamed } from './contracts.ts'

const inFlightJsonRequests = new Map<string, Promise<unknown>>()
const sourceDigestRegistry = new WeakMap<object, string>()
let sessionEpoch = 0

if (typeof globalThis.addEventListener === 'function') {
  globalThis.addEventListener('fwmigrate:session-reset', () => {
    sessionEpoch += 1
  })
}

export function getSessionEpoch(): number {
  return sessionEpoch
}

export function resetSourceSessionState(): void {
  sessionEpoch += 1
}

export function rememberSourceDigest(source: unknown, digest: string | null | undefined): void {
  if (source && typeof source === 'object' && typeof digest === 'string' && /^[0-9a-f]{64}$/.test(digest)) {
    sourceDigestRegistry.set(source, digest)
  }
}

export function getSourceDigest(source: unknown): string | undefined {
  return source && typeof source === 'object' ? sourceDigestRegistry.get(source) : undefined
}

export function deleteSourceDigest(source: unknown): void {
  if (source && typeof source === 'object') {
    sourceDigestRegistry.delete(source)
  }
}

export function assertCurrentSession(expectedEpoch: number): void {
  if (sessionEpoch !== expectedEpoch) {
    throw new DOMException('Session reset', 'AbortError')
  }
}

function rememberReturnedDigest(source: unknown, result: unknown): void {
  if (result && typeof result === 'object' && 'source_digest' in result && typeof result.source_digest === 'string') {
    rememberSourceDigest(source, result.source_digest)
  }
}

export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    const response = await fetch(path, init)
    if (response.status !== 429 || attempt >= MAX_429_RETRIES) {
      const pathname = path.split('?', 1)[0].replace(/\/$/, '')
      if (response.ok && pathname !== '/api/capabilities') {
        markStartupMilestone('first_backend_operation_success')
      }
      return response
    }
    const delayMs = computeRetryDelayMs(response, attempt)
    await response.body?.cancel?.().catch(() => {})
    await sleepWithSignal(delayMs, init.signal)
  }
}

async function readJsonResponse(response: Response): Promise<unknown> {
  try {
    return await response.json()
  } catch (cause) {
    if (!(cause instanceof SyntaxError)) throw cause
    // Proxy error pages and truncated JSON are not trusted diagnostic text.
    throw new RequestError(response.ok
      ? { error: `Server returned an invalid JSON response (${response.status})` }
      : null, response.status)
  }
}

export async function postForm<T>(path: string, formData: FormData): Promise<T> {
  const response = await apiFetch(path, { method: 'POST', body: formData })
  const data = await readJsonResponse(response)

  if (!response.ok || (isApiRecord(data) && data.success === false)) {
    throw new RequestError(data, response.status)
  }

  return data as T
}

// Browser-local artifacts are opaque references on export. Native payloads
// never carry this reserved field and keep their existing contract.
function migrationWirePayload(path: string, payload: unknown): unknown {
  if (!path.startsWith('/api/migration/') || !isApiRecord(payload)) return payload
  const artifact = payload.artifact
  if (isApiRecord(artifact) && typeof artifact._browser_ref === 'string') {
    return { ...payload, artifact: { _browser_ref: artifact._browser_ref } }
  }
  return payload
}

async function readBrowserArtifactPages(data: unknown, signal?: AbortSignal): Promise<void> {
  if (!isApiRecord(data) || !isApiRecord(data._browser_pages) || !isApiRecord(data.artifact)) return
  const artifact = data.artifact
  const ref = artifact._browser_ref
  if (typeof ref !== 'string' || !isApiRecord(artifact.report)) throw new Error('Invalid local artifact reference')
  const report = artifact.report
  const epoch = sessionEpoch
  for (const [field, total] of Object.entries(data._browser_pages)) {
    if (!['commands', 'items', 'unplanned', 'records'].includes(field) ||
      typeof total !== 'number' || !Number.isSafeInteger(total) || total < 0) throw new Error('Invalid local artifact page count')
    const rows: unknown[] = []
    while (rows.length < total) {
      assertCurrentSession(epoch)
      signal?.throwIfAborted()
      const page = await postJson<{ rows: unknown[] }>('/api/migration/browser-artifact-page', { ref, field, offset: rows.length }, signal)
      if (!Array.isArray(page.rows) || !page.rows.length || page.rows.length > total - rows.length) throw new Error('Incomplete local artifact page')
      for (const row of page.rows) rows.push(row)
    }
    assertCurrentSession(epoch)
    if (field === 'commands') artifact.commands = rows
    else if (field === 'items') report.items = rows
    else {
      if (!isApiRecord(report.coverage)) report.coverage = {}
      ;(report.coverage as Record<string, unknown>)[field] = rows
    }
  }
  delete data._browser_pages
}

export async function postJson<T>(path: string, payload: unknown, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(migrationWirePayload(path, payload)),
    signal,
  })
  const data = await readJsonResponse(response)
  if (!response.ok || (isApiRecord(data) && data.success === false)) {
    throw new RequestError(data, response.status)
  }
  await readBrowserArtifactPages(data, signal)
  return data as T
}

/** Share an identical, idempotent JSON request while it is in flight. */
export function postJsonDeduplicated<T>(
  path: string,
  payload: unknown,
  dedupeKey: string,
  signal?: AbortSignal,
): Promise<T> {
  if (signal) return postJson<T>(path, payload, signal)
  const key = `${path}\0${dedupeKey}`
  const existing = inFlightJsonRequests.get(key)
  if (existing) return existing as Promise<T>

  const pending = postJson<T>(path, payload)
  inFlightJsonRequests.set(key, pending)
  const cleanup = () => {
    if (inFlightJsonRequests.get(key) === pending) inFlightJsonRequests.delete(key)
  }
  void pending.then(cleanup, cleanup)
  return pending
}

export async function postBlob(path: string, payload: unknown, options: PostBlobOptions = {}): Promise<ExportDownload> {
  options.signal?.throwIfAborted()
  const epoch = sessionEpoch
  const direct = options.desktopTransfer !== false && Boolean(getDesktopApi()?.save_transfer)
  const response = await apiFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(direct && { 'X-Desktop-Transfer': '1' }) },
    body: JSON.stringify(migrationWirePayload(path, payload)),
    signal: options.signal,
  })
  if (!response.ok) {
    const data = await readJsonResponse(response)
    throw new RequestError(data, response.status)
  }
  if (direct && response.headers.get('X-Desktop-Transfer') === '1') {
    const artifact = await readDesktopArtifact(response, options.contentTypes)
    if (options.signal?.aborted || sessionEpoch !== epoch) {
      await discardTransfer(artifact.token)
      throw new DOMException('Export cancelled', 'AbortError')
    }
    return artifact
  }
  if (options.contentTypes) {
    const type = response.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase()
    if (!type || !options.contentTypes.includes(type)) {
      await response.body?.cancel()
      throw new RequestError({ error: 'Server returned an unexpected download format. Please retry.' }, response.status)
    }
  }
  const blob = await response.blob()
  options.signal?.throwIfAborted()
  if (options.requireNonEmpty && blob.size === 0) {
    throw new RequestError({ error: 'Server returned an empty download. Please retry.' }, response.status)
  }
  return blob
}

export async function postMigrationJson<T>(
  path: string,
  source: SourceNamed,
  payload: Record<string, unknown> = {},
  options: MigrationPostOptions = {},
): Promise<T> {
  const expectedEpoch = sessionEpoch
  const targetSource = options.targetSource ?? null
  const sourceDigest = getSourceDigest(source)
  const targetDigest = targetSource ? getSourceDigest(targetSource) : undefined

  const buildBody = (useDigests: boolean): Record<string, unknown> => {
    const body: Record<string, unknown> = { ...payload }
    if (useDigests && sourceDigest) {
      body.source_digest = sourceDigest
      if (source.source_name) body.source_name = source.source_name
    } else {
      body.source = source
    }
    if (targetSource) {
      if (useDigests && targetDigest) {
        body.target_source_digest = targetDigest
        if (targetSource.source_name) body.target_source_name = targetSource.source_name
      } else {
        body.target_source = targetSource
      }
    }
    return body
  }

  if (!sourceDigest && !targetDigest) {
    const result = await postJson<T>(path, buildBody(false), options.signal)
    assertCurrentSession(expectedEpoch)
    rememberReturnedDigest(source, result)
    return result
  }

  try {
    const result = await postJson<T>(path, buildBody(true), options.signal)
    assertCurrentSession(expectedEpoch)
    return result
  } catch (error) {
    assertCurrentSession(expectedEpoch)
    if (!isSourceExpiredError(error)) throw error
    if (sourceDigest) deleteSourceDigest(source)
    if (targetSource && targetDigest) deleteSourceDigest(targetSource)
    const rehydrated = await postJson<T>(path, buildBody(false), options.signal)
    assertCurrentSession(expectedEpoch)
    rememberReturnedDigest(source, rehydrated)
    return rehydrated
  }
}

export async function postMigrationBlob(
  path: string,
  source: SourceNamed,
  payload: Record<string, unknown> = {},
  options: PostBlobOptions = {},
): Promise<ExportDownload> {
  const expectedEpoch = sessionEpoch
  const sourceDigest = getSourceDigest(source)
  if (!sourceDigest) {
    const blob = await postBlob(path, { source, ...payload }, options)
    assertCurrentSession(expectedEpoch)
    return blob
  }
  try {
    const blob = await postBlob(path, {
      source_digest: sourceDigest,
      ...(source.source_name ? { source_name: source.source_name } : {}),
      ...payload,
    }, options)
    assertCurrentSession(expectedEpoch)
    return blob
  } catch (error) {
    assertCurrentSession(expectedEpoch)
    if (!isSourceExpiredError(error)) throw error
    deleteSourceDigest(source)
    const blob = await postBlob(path, { source, ...payload }, options)
    assertCurrentSession(expectedEpoch)
    return blob
  }
}
