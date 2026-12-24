import type { DestinationEvidence } from '../types'
import { postBlob, postJson, postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { SrxArtifact, SrxOptions, SrxReview } from './types'

const destinationPayload = (destination?: DestinationEvidence | null) => destination ? { target_metadata: destination.metadata } : {}

const prefix = '/api/migration/fortigate_to_juniper_srx'

export const proposeNewTarget = (source: SourceEvidence, options: SrxOptions) =>
  postMigrationJson<{ options: SrxOptions; hardware_verified: false; approval_required: true }>(`${prefix}/proposals`, source, { options })

export const requirements = (source: SourceEvidence, options: SrxOptions, destination?: DestinationEvidence | null) =>
  postMigrationJson<{ requirements: SrxReview['requirements']; report: SrxReview['report'] }>(`${prefix}/requirements`, source, { options, ...destinationPayload(destination) }, { targetSource: destination?.source })

export const prepare = (source: SourceEvidence, options: SrxOptions, destination?: DestinationEvidence | null) =>
  postMigrationJson<SrxReview>(`${prefix}/design/prepare`, source, { options, ...destinationPayload(destination) }, { targetSource: destination?.source })

export const approve = (source: SourceEvidence, options: SrxOptions, draft: Record<string, unknown>, selectedItems: string[], destination?: DestinationEvidence | null) =>
  postMigrationJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, source, { options, draft, selected_items: selectedItems, ...destinationPayload(destination) }, { targetSource: destination?.source })

export const build = (source: SourceEvidence, options: SrxOptions, approval: Record<string, unknown>, destination?: DestinationEvidence | null) =>
  postMigrationJson<{ artifact: SrxArtifact }>(`${prefix}/build`, source, { options, approval, ...destinationPayload(destination) }, { targetSource: destination?.source })

export const commandPreview = (artifact: SrxArtifact) =>
  postJson<{ text: string; command_sha256: string }>(`${prefix}/command-preview`, { artifact })

export const download = (source: SourceEvidence, artifact: SrxArtifact, kind: 'commands' | 'bundle', asBlob = false) =>
  kind === 'bundle' ? postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob }) : postBlob(`${prefix}/${kind}`, { artifact }, { desktopTransfer: !asBlob })

export const exportDecisions = (source: SourceEvidence, options: SrxOptions) =>
  postMigrationJson<{ document: Record<string, unknown> }>(`${prefix}/decisions/export`, source, { options })

export const importDecisions = (source: SourceEvidence, document: unknown) =>
  postMigrationJson<{ options: SrxOptions }>(`${prefix}/decisions/import`, source, { document })
