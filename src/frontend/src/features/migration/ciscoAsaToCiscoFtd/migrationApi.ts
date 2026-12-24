import { postBlob, postJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import type { ASAFtdArtifact, ASAFtdOptions, ASAFtdReview } from './types'

const prefix = '/api/migration/cisco_asa_to_cisco_ftd'
const targetPayload = (target?: DestinationEvidence | null) =>
  target ? { target_source: target.source, target_metadata: target.metadata } : {}

export const prepare = (source: SourceEvidence, options: ASAFtdOptions, target?: DestinationEvidence | null) =>
  postJson<ASAFtdReview>(`${prefix}/design/prepare`, { source, options, ...targetPayload(target) })

export const approve = (
  source: SourceEvidence,
  options: ASAFtdOptions,
  draft: ASAFtdReview['draft'],
  selected: string[],
  target?: DestinationEvidence | null,
) =>
  postJson<{ approval: Record<string, unknown> }>(`${prefix}/design/approve`, {
    source,
    options,
    draft,
    selected_items: selected,
    ...targetPayload(target),
  })

export const build = (
  source: SourceEvidence,
  options: ASAFtdOptions,
  approval: Record<string, unknown>,
  target?: DestinationEvidence | null,
) =>
  postJson<{ artifact: ASAFtdArtifact }>(`${prefix}/build`, {
    source,
    options,
    approval,
    ...targetPayload(target),
  })

export const download = (source: SourceEvidence, artifact: ASAFtdArtifact, kind: string) =>
  postBlob(`${prefix}/${kind}`, { source, artifact })
