/** Unified TypeScript contracts matching /api/conversion. */

export type ConversionScope = 'full' | 'addresses' | 'services' | 'objects'

export type ConversionStatus = 'ready' | 'partial' | 'needs_input' | 'blocked' | 'no_changes'

export type ConversionItemStatus = 'converted' | 'needs_input' | 'blocked' | 'excluded'

export interface ConversionCapability {
  family: string
  display_name: string
  eligibility: string
  required_mappings: string[]
  dependencies: string[]
  cache_boundary: 'object' | 'family' | 'atomic_group'
  scopes: ConversionScope[]
}

export interface ConversionPair {
  pair_id: string
  source_vendor: string
  target_vendor: string
  display_name: string
  target_version: string
  supported_formats: string[]
  supported_scopes: ConversionScope[]
  output_filename: string
  export_available: boolean
  offline_only: boolean
  capabilities?: ConversionCapability[]
}

export interface ConversionMappingField {
  key: string
  label: string
  family: string
  value: unknown
  suggested_value?: unknown
  required: boolean
  choices: unknown[]
  status: 'pending' | 'confirmed' | 'auto' | 'blocked'
  reason?: string | null
  source_scope?: string | null
  source_name?: string | null
  input_type?: 'text' | 'select' | 'boolean' | 'number'
  mapping_path?: string[]
}

export interface ConversionItem {
  key: string
  family: string
  source_scope: string
  source_kind: string
  source_name: string
  target_kind: string
  target_name: string
  status: ConversionItemStatus
  reason?: string | null
  dependencies: string[]
  selectable: boolean
}

export interface ConversionDiagnostic {
  code: string
  severity: 'info' | 'warning' | 'error'
  message: string
  family: string
  source_scope: string
  source_name: string
}

export interface ConversionOutputSummary {
  filename: string
  command_count: number
  command_sha256: string
  is_partial: boolean
  export_available: boolean
  preview_lines: string[]
  preview_truncated: boolean
  offline_candidate: boolean
  destination_verified: boolean
}

export interface ConversionSummary {
  total_items: number
  counts: Record<ConversionItemStatus, number>
  command_count: number
  pending_mappings: number
  diagnostic_count: number
  outside_scope_counts: Record<string, number>
  recomputed_families: string[]
  reused_families: string[]
}

export interface ConversionResult {
  conversion_id: string
  revision: number
  pair: string
  source_vendor: string
  target_vendor: string
  target_version: string
  source_id: string
  source_digest: string
  scope: ConversionScope
  status: ConversionStatus
  selected_keys: string[] | null
  summary: ConversionSummary
  mappings: ConversionMappingField[]
  items: ConversionItem[]
  diagnostics: ConversionDiagnostic[]
  output: ConversionOutputSummary
}

export interface StartConversionRequest {
  source_id?: string
  source_digest?: string
  source_name?: string
  source?: unknown
  pair: string
  scope: ConversionScope
  target_settings?: Record<string, unknown>
  mappings?: Record<string, unknown>
}

export interface PatchConversionRequest {
  revision: number
  scope?: ConversionScope
  target_settings?: Record<string, unknown>
  mappings?: Record<string, unknown>
  selected_keys?: string[]
}
