import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import type { CPOptions, CPReview, CPArtifact } from './types'

const prefix = '/api/migration/palo_alto_to_checkpoint'
const targetPayload = (target?: DestinationEvidence | null) => target ? { target_metadata: target.metadata } : {}
export const prepare = (source: SourceEvidence, options: CPOptions, target?: DestinationEvidence | null) =>
  postMigrationJson<CPReview>(`${prefix}/design/prepare`, source, { options, ...targetPayload(target) }, { targetSource: target?.source })
export const approve = (source: SourceEvidence, options: CPOptions, draft: CPReview['draft'], selected: string[], target?: DestinationEvidence | null) =>
  postMigrationJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, source, { options, draft, selected_items: selected, ...targetPayload(target) }, { targetSource: target?.source })
export const build = (source: SourceEvidence, options: CPOptions, approval: Record<string, unknown>, target?: DestinationEvidence | null) =>
  postMigrationJson<{ artifact: CPArtifact }>(`${prefix}/build`, source, { options, approval, ...targetPayload(target) }, { targetSource: target?.source })
export const download = (source: SourceEvidence, artifact: CPArtifact, kind: string, asBlob = false) => postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })
