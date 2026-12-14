import { markStartupMilestone } from '../utils/startupTelemetry.js'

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
const inFlightJsonRequests = new Map<string, Promise<unknown>>()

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
    const retryAfterSec = Number(response.headers?.get?.('Retry-After'))
    const delayMs = Number.isFinite(retryAfterSec) && retryAfterSec > 0
      ? Math.min(MAX_RETRY_DELAY_MS, retryAfterSec * 1000)
      : Math.min(MAX_RETRY_DELAY_MS, 500 * (attempt + 1))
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

export async function postBlob(path: string, payload: unknown, options: {
  signal?: AbortSignal
  contentTypes?: readonly string[]
  requireNonEmpty?: boolean
} = {}): Promise<Blob> {
  options.signal?.throwIfAborted()
  const response = await apiFetch(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: options.signal,
  })
  if (!response.ok) {
    const data = await readJsonResponse(response)
    throw new RequestError(data, response.status)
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

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}
