export type SourceNamed = {
  source_name?: string
  [key: string]: unknown
}

export type ApiSuccessEnvelope<T extends Record<string, unknown> = Record<string, unknown>> = T & {
  success?: boolean
}

export type PostBlobOptions = {
  /** Request actual bytes when composing another local artifact. */
  desktopTransfer?: boolean
  signal?: AbortSignal
  contentTypes?: readonly string[]
  requireNonEmpty?: boolean
}

export type MigrationPostOptions = {
  targetSource?: SourceNamed | null
  signal?: AbortSignal
}

export function isApiRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null
}
