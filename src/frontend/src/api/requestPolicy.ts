export const MAX_429_RETRIES = 2
export const MAX_RETRY_DELAY_MS = 3000

export function computeRetryDelayMs(response: Response, attempt: number): number {
  const retryAfterSec = Number(response.headers?.get?.('Retry-After'))
  return Number.isFinite(retryAfterSec) && retryAfterSec > 0
    ? Math.min(MAX_RETRY_DELAY_MS, retryAfterSec * 1000)
    : Math.min(MAX_RETRY_DELAY_MS, 500 * (attempt + 1))
}

export function sleepWithSignal(ms: number, signal?: AbortSignal | null): Promise<void> {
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
