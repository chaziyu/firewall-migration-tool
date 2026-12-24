import { postBlob, postJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'

export type AsaMigrationPlanItem = {
  item_id: string
  family: string
  section: string
  source_references: string[]
  source_context?: string | null
  target_name?: string | null
  target_vdom?: string | null
  target_vsys?: string | null
  settings?: Record<string, string[]>
  canonical_fields?: Record<string, unknown>
  set_paths?: string[][]
  planning_status: string
  target_action: string
  validation_status: string
  dependencies: string[]
  semantic_dependencies?: string[]
  decision_codes: string[]
  reasons: string[]
}

export type AsaMigrationDecision = {
  decision_id: string
  code: string
  severity: string
  source_context?: string | null
  source_reference: string
  affected_items?: string[]
  reason: string
  required_action?: string
  resolved?: boolean
}

export type AsaMigrationReview = {
  success?: boolean
  source_digest: string
  target_digest?: string | null
  plan: {
    target_vdom?: string
    target_vsys?: string
    virtual_router?: string
    scope?: {
      mode: string
      firewall_mode: string
      selected_context?: string | null
      available_contexts?: string[]
      issues?: string[]
      blocked?: boolean
    } | null
    items: AsaMigrationPlanItem[]
    decisions: AsaMigrationDecision[]
    findings?: string[]
    deployment_ready: boolean
    deployment_blockers?: string[]
  }
  report: Record<string, unknown>
  decisions: {
    total_decisions?: number
    unresolved_blockers?: number
    decisions: AsaMigrationDecision[]
  }
  coverage: Record<string, unknown>
  validation: Record<string, unknown>
  manifest: Record<string, unknown>
  candidate_commands: string[]
  deployable_commands: string[]
  deployment_ready: boolean
}

const prefix = '/api/migration/cisco_asa_to_fortigate'

export const review = (
  source: SourceEvidence,
  options: Record<string, unknown>,
  targetSource?: SourceEvidence | null,
) =>
  postJson<AsaMigrationReview>(`${prefix}/review`, {
    source,
    options,
    ...(targetSource ? { target_source: targetSource } : {}),
  })

export const commandPreview = (
  source: SourceEvidence,
  options: Record<string, unknown>,
  targetSource?: SourceEvidence | null,
) =>
  postJson<{
    success: boolean
    candidate_text: string
    candidate_sha256: string
    deployable_text?: string | null
    deployable_sha256?: string | null
    deployment_ready: boolean
  }>(`${prefix}/command-preview`, {
    source,
    options,
    ...(targetSource ? { target_source: targetSource } : {}),
  })

export const download = (
  source: SourceEvidence,
  options: Record<string, unknown>,
  kind: 'commands' | 'bundle',
  targetSource?: SourceEvidence | null,
) =>
  postBlob(`${prefix}/${kind}`, {
    source,
    options,
    ...(targetSource ? { target_source: targetSource } : {}),
  })
