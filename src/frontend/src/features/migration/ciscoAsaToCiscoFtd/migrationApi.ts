import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import type { ASAFtdArtifact, ASAFtdOptions, ASAFtdReview } from './types'

const prefix = '/api/migration/cisco_asa_to_cisco_ftd'
const targetPayload = (target?: DestinationEvidence | null) =>
  target ? { target_metadata: target.metadata } : {}

export const prepare = (source: SourceEvidence, options: ASAFtdOptions, target?: DestinationEvidence | null) =>
  postMigrationJson<ASAFtdReview>(`${prefix}/design/prepare`, source, { options, ...targetPayload(target) }, { targetSource: target?.source })

export const approve = (
  source: SourceEvidence,
  options: ASAFtdOptions,
  draft: ASAFtdReview['draft'],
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
  options: ASAFtdOptions,
  approval: Record<string, unknown>,
  target?: DestinationEvidence | null,
) =>
  postMigrationJson<{ artifact: ASAFtdArtifact }>(`${prefix}/build`, source, {
    options,
    approval,
    ...targetPayload(target),
  }, { targetSource: target?.source })

export const download = (source: SourceEvidence, artifact: ASAFtdArtifact, kind: string, asBlob = false) =>
  postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })
