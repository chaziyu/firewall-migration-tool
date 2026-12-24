import type { DestinationEvidence } from '../types'
import { postMigrationBlob, postMigrationJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { CheckPointArtifact, CheckPointOptions, CheckPointReview } from './types'

const destinationPayload = (destination?: DestinationEvidence | null) => destination ? { target_metadata: destination.metadata } : {}

const prefix = '/api/migration/fortigate_to_checkpoint'

export const requirements = (source: SourceEvidence, options: CheckPointOptions, destination?: DestinationEvidence | null) =>
  postMigrationJson<{ options?: CheckPointOptions; source_vdoms?: string[]; requirements: CheckPointReview['requirements']; report: CheckPointReview['report'] }>(`${prefix}/requirements`, source, { options, ...destinationPayload(destination) }, { targetSource: destination?.source })

export const prepare = (source: SourceEvidence, options: CheckPointOptions, destination?: DestinationEvidence | null) =>
  postMigrationJson<CheckPointReview>(`${prefix}/design/prepare`, source, { options, ...destinationPayload(destination) }, { targetSource: destination?.source })

export const approve = (source: SourceEvidence, options: CheckPointOptions, draft: Record<string, unknown>, selected: string[], destination?: DestinationEvidence | null) =>
  postMigrationJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, source, { options, draft, selected_items: selected, ...destinationPayload(destination) }, { targetSource: destination?.source })

export const build = (source: SourceEvidence, options: CheckPointOptions, approval: Record<string, unknown>, destination?: DestinationEvidence | null) =>
  postMigrationJson<{ artifact: CheckPointArtifact }>(`${prefix}/build`, source, { options, approval, ...destinationPayload(destination) }, { targetSource: destination?.source })

export const preview = (source: SourceEvidence, artifact: CheckPointArtifact) =>
  postMigrationJson<{ files: Record<string, { text: string; sha256: string; byte_count: number }>; report: CheckPointReview['report'] }>(`${prefix}/artifact-preview`, source, { artifact })

export const download = (source: SourceEvidence, artifact: CheckPointArtifact,
                        kind: 'management-operations' | 'management-commands' | 'gaia-config' | 'bindings' | 'bundle', asBlob = false) =>
  postMigrationBlob(`${prefix}/${kind}`, source, { artifact }, { desktopTransfer: !asBlob })

export const exportDecisions = (source: SourceEvidence, options: CheckPointOptions) =>
  postMigrationJson<{ document: Record<string, unknown> }>(`${prefix}/decisions/export`, source, { options })

export const importDecisions = (source: SourceEvidence, document: unknown) =>
  postMigrationJson<{ options: CheckPointOptions }>(`${prefix}/decisions/import`, source, { document })
