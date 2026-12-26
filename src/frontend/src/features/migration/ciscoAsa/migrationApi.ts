import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'

export type AsaRow = {
  key: string
  item_id: string
  family: string
  section: string
  source_references: string[]
  source_context?: string | null
  target_name?: string | null
  target_scope: string
  render_disposition: string
  planning_status: string
  target_action: string
  validation_status: string
  dependencies: string[]
  semantic_dependencies: string[]
  decision_codes: string[]
  reasons: string[]
  blockers: string[]
  warnings: string[]
  source_order?: number | null
  missing_secret?: boolean
}

export type AsaDraft = {
  digest: string
  pair_id: string
  source_digest: string
  planning_scope: string
  selected_context?: string | null
  available_contexts: string[]
  source_mode: string
  scope_blocked: boolean
  configuration: AsaRow[]
  decisions: Array<{
    decision_id: string
    code: string
    severity: string
    source_context?: string | null
    source_reference: string
    affected_items?: string[]
    reason: string
    required_action?: string
    resolved?: boolean
  }>
  findings: Array<{ severity: string; message: string; blocking: boolean }>
  suggestions?: {
    interfaces?: Array<{ name: string; nameif: string; security_level?: number | null }>
  }
}

export type AsaArtifact = {
  artifact_id: string
  _browser_ref?: string
  commands: string[]
  command_count: number
  command_sha256: string
  is_partial: boolean
  expires_at: number
  report: {
    plan_status: string
    command_count: number
    command_sha256: string
  }
}

export const prepare = (pair: string, source: SourceEvidence, inputs: Record<string, unknown>) =>
  postMigrationJson<{ draft: AsaDraft }>(`/api/migration/${pair}/design/prepare`, source, inputs)

export const generate = (
  pair: string,
  source: SourceEvidence,
  inputs: Record<string, unknown>,
  digest: string,
  selected: string[],
) =>
  postMigrationJson<{ artifact: AsaArtifact }>(`/api/migration/${pair}/design/generate`, source, {
    ...inputs,
    draft_digest: digest,
    selected_groups: selected,
  })

export const download = (
  pair: string,
  source: SourceEvidence,
  artifact: AsaArtifact | { _browser_ref: string },
  kind: 'commands' | 'bundle',
  asBlob = false,
) =>
  postMigrationBlob(`/api/migration/${pair}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })

export function selection(rows: AsaRow[], roots: string[]): string[] {
  const byKey = new Map(rows.map((row) => [row.key, row]))
  const selected = new Set(roots)
  for (const key of selected) {
    const row = byKey.get(key)
    if (!row || !['CREATE', 'CONFIGURE'].includes(row.render_disposition) || row.blockers.length) {
      throw new Error('Selected configuration has blocked prerequisites')
    }
    for (const dependency of row.dependencies) {
      selected.add(dependency)
    }
    for (const semDep of row.semantic_dependencies ?? []) {
      const target = byKey.get(semDep)
      if (target && ['CREATE', 'CONFIGURE'].includes(target.render_disposition)) {
        selected.add(semDep)
      }
    }
  }
  return [...selected]
}
