import { isApiRecord } from './contracts.ts'

export class RequestError extends Error {
  readonly details: Record<string, unknown>
  readonly status: number
  readonly code: string | undefined

  constructor(data: unknown, status: number) {
    const details = isApiRecord(data) ? data : {}
    const result = isApiRecord(details.result) ? details.result : {}
    const validation = isApiRecord(result.validation) ? result.validation : result
    const messages = [details.error, result.failure_message, validation.response]
      .filter((value): value is string => typeof value === 'string' && value.length > 0)
    super([...new Set(messages)].join('\n') || `Request failed (${status})`)
    this.name = 'RequestError'
    this.details = details
    this.status = status
    this.code = typeof details.error_code === 'string' ? details.error_code : undefined
  }
}

export function isSourceExpiredError(error: unknown): boolean {
  return error instanceof RequestError && (error.status === 410 || error.details.error_code === 'source_expired')
}
