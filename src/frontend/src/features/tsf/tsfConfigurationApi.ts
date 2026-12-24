import { postJson } from '../../api/client'
import type { SourcePreviewData } from '../source/types'
import { getJson } from './tsfApi'

export type ConfigurationCatalog = {
  candidates: { path: string; size: number; eligible: boolean; reason: string }[]
  excluded: string[]
  limited?: boolean
}
export type ConfigurationDiffRow = {
  id: string; change: string; item: string; scope: string; object_type: string
  details: string; ambiguous_identity?: boolean
  fields: { field: string; before: string | null; after: string | null }[]
}
export type ConfigurationComparison = {
  identity: 'same' | 'different' | 'unverified'
  identity_evidence: Record<string, { source: string; line: number }[]>
  result: {
    summary: Record<string, number>; warning: string; coverage: string[]
    domains: { name: string; count: number; rows: ConfigurationDiffRow[] }[]
  }
  limited: boolean
}
export function fetchConfigurationCatalog(sessionId: string, signal?: AbortSignal) {
  return getJson<ConfigurationCatalog>(`/api/tsf/configuration?session_id=${encodeURIComponent(sessionId)}`, signal)
}
export function openTsfConfiguration(sessionId: string, path: string, signal?: AbortSignal) {
  return postJson<SourcePreviewData>('/api/tsf/configuration/open', { session_id: sessionId, path }, signal)
}
export function compareTsfConfigurations(sessionId: string, path: string, comparisonId: string, comparisonPath: string, signal?: AbortSignal) {
  return postJson<ConfigurationComparison>('/api/tsf/configuration/compare', {
    session_id: sessionId, path, comparison_session_id: comparisonId, comparison_path: comparisonPath,
  }, signal)
}
