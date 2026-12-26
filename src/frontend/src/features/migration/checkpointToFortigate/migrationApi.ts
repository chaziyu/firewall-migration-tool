import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { CPFGArtifact, CPFGOptions, CPFGReview } from './types'

const prefix = '/api/migration/checkpoint_to_fortigate'

export const prepare = (source: SourceEvidence, options: CPFGOptions) =>
  postMigrationJson<CPFGReview>(`${prefix}/design/prepare`, source, { options })

export const approve = (
  source: SourceEvidence,
  options: CPFGOptions,
  draft: CPFGReview['draft'],
  selected: string[],
) =>
  postMigrationJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, source, {
    options,
    draft,
    selected_items: selected,
  })

export const build = (
  source: SourceEvidence,
  options: CPFGOptions,
  approval: Record<string, unknown>,
) =>
  postMigrationJson<{ artifact: CPFGArtifact }>(`${prefix}/build`, source, {
    options,
    approval,
  })

export const download = (source: SourceEvidence, artifact: CPFGArtifact, kind: 'commands' | 'bundle', asBlob = false) =>
  postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })
