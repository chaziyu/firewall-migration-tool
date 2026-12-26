import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'

export type CheckpointRow = {
  key: string; family: string; source_scope: string; source_name: string; target_name: string
  source_kind: string; dependencies: string[]; blockers: string[]; render_disposition: string
}
export type CheckpointDraft = {
  digest: string; configuration: CheckpointRow[]
  decisions: Array<{ key: string; label: string; target_field: string; source_name: string; value?: string | null; choices?: string[] }>
  findings: Array<{ code: string; blocking: boolean; message: string }>
}
export type CheckpointArtifact = {
  artifact_id: string; _browser_ref?: string; commands: string[]; command_count: number; expires_at: number
  report: { plan_status: string; items: CheckpointRow[] }
}
export const prepare = (pair: string, source: SourceEvidence, inputs: Record<string, unknown>) =>
  postMigrationJson<{ draft: CheckpointDraft }>(`/api/migration/${pair}/design/prepare`, source, inputs)
export const generate = (pair: string, source: SourceEvidence, inputs: Record<string, unknown>, digest: string, selected: string[]) =>
  postMigrationJson<{ artifact: CheckpointArtifact }>(`/api/migration/${pair}/design/generate`, source, {
    ...inputs, draft_digest: digest, selected_groups: selected,
  })
export const download = (pair: string, source: SourceEvidence, artifact: CheckpointArtifact | { _browser_ref: string }, kind: 'commands' | 'bundle', asBlob = false) =>
  postMigrationBlob(`/api/migration/${pair}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })

export function selection(rows: CheckpointRow[], roots: string[]) {
  const byKey = new Map(rows.map(row => [row.key, row]))
  const selected = new Set(roots)
  const branches = new Set(rows.filter(row => ['CPOrderedLayerBranch', 'CPAccessLayerCleanup'].includes(row.source_kind)).map(row => row.key))
  let expandedBranches = false
  for (const key of selected) {
    const row = byKey.get(key)
    if (!row || !['CREATE', 'CONFIGURE'].includes(row.render_disposition) || row.blockers.length)
      throw new Error('Selected configuration has blocked prerequisites')
    if (!expandedBranches && branches.has(key)) {
      expandedBranches = true
      for (const branch of branches) selected.add(branch)
    }
    for (const dependency of row.dependencies) selected.add(dependency)
  }
  return [...selected]
}
