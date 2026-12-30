import { getDesktopApi } from '../platform/desktop/bridge.ts'
import { discardTransfer, readDesktopArtifact, type ExportDownload } from '../platform/desktop/transfers.ts'
import { markStartupMilestone } from '../platform/desktop/startupTelemetry.ts'
import {
  isApiRecord,
  type PostBlobOptions,
} from './contracts.ts'
import { RequestError } from './errors.ts'
import { computeRetryDelayMs, MAX_429_RETRIES, sleepWithSignal } from './requestPolicy.ts'

export { isSourceExpiredError, RequestError } from './errors.ts'
export type { ApiSuccessEnvelope, PostBlobOptions, SourceNamed } from './contracts.ts'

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

export async function postJson<T>(path: string, payload: unknown, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  })
  const data = await readJsonResponse(response)
  if (!response.ok || (isApiRecord(data) && data.success === false)) {
    throw new RequestError(data, response.status)
  }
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
    body: JSON.stringify(payload),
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
