import { getApiTransport } from './transports/index.ts'
import type { ApiJsonResult, ApiTransportResult } from './transports/contracts.ts'
import { markDesktopArtifactBlob } from '../utils/desktop.ts'

export class RequestError extends Error {
  readonly details: Record<string, unknown>
  readonly status: number

  constructor(data: unknown, status: number) {
    const details = isRecord(data) ? data : {}
    const result = isRecord(details.result) ? details.result : {}
    const validation = isRecord(result.validation) ? result.validation : result
    const messages = [details.error, result.failure_message, validation.response]
      .filter((value): value is string => typeof value === 'string' && value.length > 0)
    super([...new Set(messages)].join('\n') || `Request failed (${status})`)
    this.name = 'RequestError'
    this.details = details
    this.status = status
  }
}

const MAX_429_RETRIES = 2
const MAX_RETRY_DELAY_MS = 3000

function sleepWithSignal(ms: number, signal?: AbortSignal | null): Promise<void> {
  if (ms <= 0) return Promise.resolve()
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException('Aborted', 'AbortError'))
      return
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort)
      resolve()
    }, ms)
    function onAbort() {
      clearTimeout(timer)
      reject(signal?.reason ?? new DOMException('Aborted', 'AbortError'))
    }
    signal?.addEventListener('abort', onAbort, { once: true })
  })
}

async function requestWithRetry(
  send: (path: string, init: RequestInit) => Promise<ApiTransportResult>,
  path: string,
  init: RequestInit,
): Promise<ApiTransportResult> {
  for (let attempt = 0; ; attempt++) {
    const response = await send(path, init)
    if (response.status !== 429 || attempt >= MAX_429_RETRIES) {
      return response
    }
    const retryAfterSec = Number(response.headers?.get?.('Retry-After'))
    const delayMs = Number.isFinite(retryAfterSec) && retryAfterSec > 0
      ? Math.min(MAX_RETRY_DELAY_MS, retryAfterSec * 1000)
      : Math.min(MAX_RETRY_DELAY_MS, 500 * (attempt + 1))
    if (response instanceof Response) await response.body?.cancel?.().catch(() => {})
    await sleepWithSignal(delayMs, init.signal)
  }
}

export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const result = await requestWithRetry((requestPath, requestInit) =>
    getApiTransport().request({ path: requestPath, init: requestInit }), path, init)
  return toResponse(result)
}

function toResponse(result: ApiTransportResult): Response {
  if (isApiJsonResult(result)) return new TypedJsonResponse(result)
  return result as Response
}

function isApiJsonResult(result: ApiTransportResult): result is ApiJsonResult {
  return typeof result === 'object' && result !== null && 'data' in result
    && 'status' in result && 'headers' in result
}

class TypedJsonResponse extends Response {
  private readonly result: ApiJsonResult

  constructor(result: ApiJsonResult) {
    super(null, { status: result.status, headers: result.headers })
    this.result = result
  }

  override get ok(): boolean { return this.result.ok }
  override json(): Promise<unknown> { return Promise.resolve(this.result.data) }
  override text(): Promise<string> { return Promise.resolve(JSON.stringify(this.result.data)) }
}

async function apiUpload(path: string, init: RequestInit): Promise<Response> {
  const result = await requestWithRetry((requestPath, requestInit) =>
    getApiTransport().upload({ path: requestPath, init: requestInit }), path, init)
  return toResponse(result)
}

async function apiDownload(path: string, init: RequestInit): Promise<Response> {
  const result = await requestWithRetry((requestPath, requestInit) =>
    getApiTransport().download({ path: requestPath, init: requestInit }), path, init)
  return toResponse(result)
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
  const response = await apiUpload(path, { method: 'POST', body: formData })
  const data = await readJsonResponse(response)

  if (!response.ok || (isRecord(data) && data.success === false)) {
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
  if (!response.ok || (isRecord(data) && data.success === false)) {
    throw new RequestError(data, response.status)
  }
  return data as T
}

export async function postBlob(path: string, payload: unknown, options: {
  signal?: AbortSignal
  contentTypes?: readonly string[]
  requireNonEmpty?: boolean
} = {}): Promise<Blob> {
  options.signal?.throwIfAborted()
  const response = await apiDownload(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: options.signal,
  })
  if (!response.ok) {
    const data = await readJsonResponse(response)
    throw new RequestError(data, response.status)
  }
  const artifactToken = response.headers.get('X-Fwmigrate-Artifact-Token')
  if (artifactToken) return markDesktopArtifactBlob(new Blob(), artifactToken)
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}
