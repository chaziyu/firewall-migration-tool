import { postBlob, postJson } from '../../../api/client'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { AsaMigrationReview } from '../ciscoAsaToFortigate/migrationApi'

export type {
  AsaMigrationDecision,
  AsaMigrationPlanItem,
  AsaMigrationReview,
} from '../ciscoAsaToFortigate/migrationApi'

const prefix = '/api/migration/cisco_asa_to_palo_alto'

export const review = (
  source: SourceEvidence,
  options: Record<string, unknown>,
  targetSource?: SourceEvidence | null,
) =>
  postJson<AsaMigrationReview>(`${prefix}/review`, {
    source,
    options,
    ...(targetSource ? { target_source: targetSource } : {}),
  })

export const commandPreview = (
  source: SourceEvidence,
  options: Record<string, unknown>,
  targetSource?: SourceEvidence | null,
) =>
  postJson<{
    success: boolean
    candidate_text: string
    candidate_sha256: string
    deployable_text?: string | null
    deployable_sha256?: string | null
    deployment_ready: boolean
  }>(`${prefix}/command-preview`, {
    source,
    options,
    ...(targetSource ? { target_source: targetSource } : {}),
  })

export const download = (
  source: SourceEvidence,
  options: Record<string, unknown>,
  kind: 'commands' | 'bundle',
  targetSource?: SourceEvidence | null,
) =>
  postBlob(`${prefix}/${kind}`, {
    source,
    options,
    ...(targetSource ? { target_source: targetSource } : {}),
  })
