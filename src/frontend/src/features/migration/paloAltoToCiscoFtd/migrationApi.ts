import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import type { FTDOptions, FTDReview, FTDArtifact } from './types'

const prefix = '/api/migration/palo_alto_to_cisco_ftd'
const targetPayload = (target?: DestinationEvidence | null) =>
  target ? { target_metadata: target.metadata } : {}

export const prepare = (source: SourceEvidence, options: FTDOptions, target?: DestinationEvidence | null) =>
  postMigrationJson<FTDReview>(`${prefix}/design/prepare`, source, { options, ...targetPayload(target) }, { targetSource: target?.source })

export const approve = (
  source: SourceEvidence,
  options: FTDOptions,
  draft: FTDReview['draft'],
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
  options: FTDOptions,
  approval: Record<string, unknown>,
  target?: DestinationEvidence | null,
) =>
  postMigrationJson<{ artifact: FTDArtifact }>(`${prefix}/build`, source, {
    options,
    approval,
    ...targetPayload(target),
  }, { targetSource: target?.source })

export const download = (source: SourceEvidence, artifact: FTDArtifact, kind: string, asBlob = false) =>
  postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })
