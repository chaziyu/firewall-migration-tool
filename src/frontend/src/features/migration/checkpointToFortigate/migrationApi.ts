import { postBlob, postJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'
import type { CPFGArtifact, CPFGOptions, CPFGReview } from './types'

const prefix = '/api/migration/checkpoint_to_fortigate'
const targetPayload = (target?: DestinationEvidence | null) =>
  target ? { target_source: target.source, target_metadata: target.metadata } : {}

export const prepare = (source: SourceEvidence, options: CPFGOptions, target?: DestinationEvidence | null) =>
  postJson<CPFGReview>(`${prefix}/design/prepare`, { source, options, ...targetPayload(target) })

export const approve = (
  source: SourceEvidence,
  options: CPFGOptions,
  draft: CPFGReview['draft'],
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
  options: CPFGOptions,
  approval: Record<string, unknown>,
  target?: DestinationEvidence | null,
) =>
  postJson<{ artifact: CPFGArtifact }>(`${prefix}/build`, {
    source,
    options,
    approval,
    ...targetPayload(target),
  })

export const download = (source: SourceEvidence, artifact: CPFGArtifact, kind: 'commands' | 'bundle') =>
  postBlob(`${prefix}/${kind}`, { source, artifact })
