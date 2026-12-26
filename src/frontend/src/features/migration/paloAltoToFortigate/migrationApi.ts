import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { FortiGateArtifact, FortiGateDraft } from './types'

const prefix = '/api/migration/palo_alto_to_fortigate'
export const prepare = (source: SourceEvidence, inputs: Record<string, unknown>) =>
  postMigrationJson<{ draft: FortiGateDraft }>(`${prefix}/design/prepare`, source, inputs)
export const generate = (source: SourceEvidence, inputs: Record<string, unknown>, digest: string, selected: string[]) =>
  postMigrationJson<{ artifact: FortiGateArtifact }>(`${prefix}/design/generate`, source, {
    ...inputs, draft_digest: digest, selected_groups: selected,
  })
export const download = (source: SourceEvidence, artifact: FortiGateArtifact | { _browser_ref: string }, kind: 'commands' | 'bundle', asBlob = false) =>
  postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })

export function selection(rows: FortiGateDraft['configuration'], selected: string[]) {
  const byKey = new Map(rows.map(row => [row.key, row]))
  const result = new Set(selected)
  for (const key of result) {
    const row = byKey.get(key)
    if (!row || !['CREATE', 'CONFIGURE', 'REUSE'].includes(row.render_disposition) || row.blocking_reasons.length) {
      throw new Error('Selected configuration has blocked prerequisites')
    }
    for (const parent of row.dependencies) result.add(parent)
  }
  return [...result]
}
