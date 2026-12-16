export const STARTUP_DEADLINE_MS: number
export const STARTUP_REQUEST_TIMEOUT_MS: number
export const MAX_CAPABILITY_RETRIES: number
export function getCapabilityRetryDelay(
  nowMs: number,
  deadlineMs: number,
  retryCount: number,
  retryAfterSeconds: number,
): number | null
