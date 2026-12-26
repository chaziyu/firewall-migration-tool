import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { CPPANArtifact, CPPANOptions, CPPANReview } from './types'

const prefix = '/api/migration/checkpoint_to_palo_alto'

export const prepare = (source: SourceEvidence, options: CPPANOptions) =>
  postMigrationJson<CPPANReview>(`${prefix}/design/prepare`, source, { options })

export const approve = (
  source: SourceEvidence,
  options: CPPANOptions,
  draft: CPPANReview['draft'],
  selected: string[],
) =>
  postMigrationJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, source, {
    options,
    draft,
    selected_items: selected,
  })

export const build = (
  source: SourceEvidence,
  options: CPPANOptions,
  approval: Record<string, unknown>,
) =>
  postMigrationJson<{ artifact: CPPANArtifact }>(`${prefix}/build`, source, {
    options,
    approval,
  })

export const download = (source: SourceEvidence, artifact: CPPANArtifact, kind: 'commands' | 'bundle', asBlob = false) =>
  postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })
