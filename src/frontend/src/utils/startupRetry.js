export const STARTUP_DEADLINE_MS = 30_000
export const STARTUP_REQUEST_TIMEOUT_MS = 6_000
export const MAX_CAPABILITY_RETRIES = 3

export function getCapabilityRetryDelay(nowMs, deadlineMs, retryCount, retryAfterSeconds) {
  if (retryCount >= MAX_CAPABILITY_RETRIES || nowMs >= deadlineMs) return null
  const remainingMs = deadlineMs - nowMs
  const retryAfterMs = Number(retryAfterSeconds) * 1000
  const preferredMs = Number.isFinite(retryAfterMs) && retryAfterMs > 0
    ? Math.min(10_000, retryAfterMs)
    : Math.min(8_000, 500 * 2 ** retryCount)
  return Math.min(preferredMs, remainingMs)
}
