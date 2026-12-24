import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { SRXArtifact, SRXOptions, SRXReview } from './types'
import type { DestinationEvidence } from '../types'

const prefix = '/api/migration/palo_alto_to_juniper_srx'
const targetPayload = (target?: DestinationEvidence | null) => target ? { target_metadata: target.metadata } : {}
export const prepare = (source: SourceEvidence, options: SRXOptions, target?: DestinationEvidence | null) =>
  postMigrationJson<SRXReview>(`${prefix}/design/prepare`, source, { options, ...targetPayload(target) }, { targetSource: target?.source })
export const approve = (source: SourceEvidence, options: SRXOptions, draft: SRXReview['draft'], selected: string[], target?: DestinationEvidence | null) =>
  postMigrationJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, source, { options, draft, selected_items: selected, ...targetPayload(target) }, { targetSource: target?.source })
export const build = (source: SourceEvidence, options: SRXOptions, approval: Record<string, unknown>, target?: DestinationEvidence | null) =>
  postMigrationJson<{ artifact: SRXArtifact }>(`${prefix}/build`, source, { options, approval, ...targetPayload(target) }, { targetSource: target?.source })
export const download = (source: SourceEvidence, artifact: SRXArtifact, kind: 'commands' | 'bundle', asBlob = false) =>
  postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })
