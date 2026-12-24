import type { SourceEvidence } from '../../../../storage/workspaceTypes'

export type Context = {
  vendor: 'fortigate' | 'palo_alto' | 'checkpoint'
  sourceEvidence: SourceEvidence
  onNavigateObject: (id: string, section: string) => void
}
export type Query = {
  offset?: number; limit?: number; scope?: string; family?: string; filter?: string
  search?: string; sort?: string; parent?: string; focus?: string; reference_offset?: number; uncertain?: boolean
}
export type Reference = {
  source_object_id: string; source_section?: string; source_name?: string; reference_field: string
  configured_name: string; resolution_status: string; resolution_reason?: string; scope_id?: string
}
export type Address = {
  object_id: string; name: string; scope_id: string; normalized_value: string; address_kind: string
  associated_interface?: string; direct_count: number; indirect_count: number
  direct_reference_occurrences: number; indirect_reference_occurrences?: number; usage_status: string
  direct?: Reference[]; indirect?: Reference[]
}
export type Duplicate = { duplicate_kind: string; scope_id: string; members: Address[] }
export type Pair = { left: Address; right?: Address; relation: string; count?: number }
export type Findings = { duplicates: Duplicate; overlaps: Pair; usage: Address }
export type Mode = keyof Findings
export type Response<M extends Mode> = M extends Mode ? {
  success: true; analysis_type: M; source_digest: string; results: Findings[M][]
  scopes: string[]; summary: Record<string, number>
  coverage: { analyzed: number; excluded: number; complete: boolean; uncertain: number; evidence?: Reference[]; cycles: number; limitation: string }
  pagination: { offset: number; limit: number; total: number | null; has_more: boolean }
} : never
export const modes = { duplicates: 'Potential Duplicates', overlaps: 'Address Overlaps', usage: 'Object Usage' }
export const labels: Record<string, string> = {
  duplicate_name: 'Duplicate Name', same_static_definition: 'Same Address Definition',
  equivalent_address_set: 'Equivalent Address Range', review: 'Review candidates',
  equal: 'Equal Range', partial_overlap: 'Partial Overlap', contains: 'Containment',
  referenced: 'Referenced', no_references_found: 'No references found', unverified: 'Unverified',
}
