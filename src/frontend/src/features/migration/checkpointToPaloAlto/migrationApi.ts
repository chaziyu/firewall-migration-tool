import { postBlob, postJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import type { CPPANArtifact, CPPANOptions, CPPANReview } from './types'

const prefix = '/api/migration/checkpoint_to_palo_alto'
const targetPayload = (target?: DestinationEvidence | null) =>
  target ? { target_source: target.source, target_metadata: target.metadata } : {}

export const prepare = (source: SourceEvidence, options: CPPANOptions, target?: DestinationEvidence | null) =>
  postJson<CPPANReview>(`${prefix}/design/prepare`, { source, options, ...targetPayload(target) })

export const approve = (
  source: SourceEvidence,
  options: CPPANOptions,
  draft: CPPANReview['draft'],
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
  options: CPPANOptions,
  approval: Record<string, unknown>,
  target?: DestinationEvidence | null,
) =>
  postJson<{ artifact: CPPANArtifact }>(`${prefix}/build`, {
    source,
    options,
    approval,
    ...targetPayload(target),
  })

export const download = (source: SourceEvidence, artifact: CPPANArtifact, kind: 'commands' | 'bundle') =>
  postBlob(`${prefix}/${kind}`, { source, artifact })
