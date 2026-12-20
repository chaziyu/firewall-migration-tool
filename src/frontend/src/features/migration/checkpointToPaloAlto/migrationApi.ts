import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import type { CPPANArtifact, CPPANOptions, CPPANReview } from './types'

const prefix = '/api/migration/checkpoint_to_palo_alto'
const targetPayload = (target?: DestinationEvidence | null) =>
  target ? { target_metadata: target.metadata } : {}

export const prepare = (source: SourceEvidence, options: CPPANOptions, target?: DestinationEvidence | null) =>
  postMigrationJson<CPPANReview>(`${prefix}/design/prepare`, source, { options, ...targetPayload(target) }, { targetSource: target?.source })

export const approve = (
  source: SourceEvidence,
  options: CPPANOptions,
  draft: CPPANReview['draft'],
  selected: string[],
  target?: DestinationEvidence | null,
) =>
  postMigrationJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, source, {
    options,
    draft,
    selected_items: selected,
    ...targetPayload(target),
  }, { targetSource: target?.source })

export const build = (
  source: SourceEvidence,
  options: CPPANOptions,
  approval: Record<string, unknown>,
  target?: DestinationEvidence | null,
) =>
  postMigrationJson<{ artifact: CPPANArtifact }>(`${prefix}/build`, source, {
    options,
    approval,
    ...targetPayload(target),
  }, { targetSource: target?.source })

export const download = (source: SourceEvidence, artifact: CPPANArtifact, kind: 'commands' | 'bundle', asBlob = false) =>
  postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })
