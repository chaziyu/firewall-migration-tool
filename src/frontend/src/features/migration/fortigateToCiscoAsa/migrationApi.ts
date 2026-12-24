import type { DestinationEvidence } from '../types'
import { postBlob, postJson, postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { AsaArtifact, AsaOptions, AsaReview } from './types'

const destinationPayload = (destination?: DestinationEvidence | null) => destination ? { target_metadata: destination.metadata } : {}

const prefix = '/api/migration/fortigate_to_cisco_asa'
export const requirements = (source: SourceEvidence, options: Partial<AsaOptions>, destination?: DestinationEvidence | null) =>
  postMigrationJson<{ requirements: AsaReview['requirements']; report: AsaReview['report'] }>(`${prefix}/requirements`, source, { options, ...destinationPayload(destination) }, { targetSource: destination?.source })
export const prepare = (source: SourceEvidence, options: AsaOptions, destination?: DestinationEvidence | null) =>
  postMigrationJson<AsaReview>(`${prefix}/design/prepare`, source, { options, ...destinationPayload(destination) }, { targetSource: destination?.source })
export const approve = (source: SourceEvidence, options: AsaOptions, draft: Record<string, unknown>, selected: string[], destination?: DestinationEvidence | null) =>
  postMigrationJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, source, { options, draft, selected_items: selected, ...destinationPayload(destination) }, { targetSource: destination?.source })
export const build = (source: SourceEvidence, options: AsaOptions, approval: Record<string, unknown>, destination?: DestinationEvidence | null) =>
  postMigrationJson<{ artifact: AsaArtifact }>(`${prefix}/build`, source, { options, approval, ...destinationPayload(destination) }, { targetSource: destination?.source })
export const commandPreview = (artifact: AsaArtifact) =>
  postJson<{ text: string; command_sha256: string }>(`${prefix}/command-preview`, { artifact })
export const download = (source: SourceEvidence, artifact: AsaArtifact, kind: 'commands' | 'bundle', asBlob = false) =>
  kind === 'commands' ? postBlob(`${prefix}/${kind}`, { artifact }, { desktopTransfer: !asBlob }) : postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })
export const exportDecisions = (source: SourceEvidence, options: AsaOptions) =>
  postMigrationJson<{ document: Record<string, unknown> }>(`${prefix}/decisions/export`, source, { options })
export const importDecisions = (source: SourceEvidence, document: unknown) =>
  postMigrationJson<{ options: AsaOptions }>(`${prefix}/decisions/import`, source, { document })
