import type { SourcePreviewData } from '../features/source/types'
import type { ConversionResult } from '../features/conversion/types'

export type SourceEvidence = {
  vendor?: string
  source_text: string
  source_name?: string
  evidence_id?: string
  [key: string]: unknown
}

export type Workspace = {
  conversionId?: string
  conversionResult?: ConversionResult | null
  updatedAt: number
  preview: SourcePreviewData | null
  targetSource: SourceEvidence | null
  targetDevice: string
  [key: string]: unknown
}
