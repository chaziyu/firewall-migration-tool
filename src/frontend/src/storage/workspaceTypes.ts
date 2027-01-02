import type { SourcePreviewData } from '../features/source/types'

export type SourceEvidence = {
  vendor?: string
  source_text?: string
  source_name?: string
  evidence_id?: string
  [key: string]: unknown
}

export type Workspace = {
  updatedAt: number
  preview: SourcePreviewData | null
  [key: string]: unknown
}
