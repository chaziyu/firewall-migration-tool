import { postMigrationBlob, postMigrationJson } from '../../../api/client'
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
) =>
  postMigrationJson<AsaMigrationReview>(`${prefix}/review`, source, { options })

export const commandPreview = (
  source: SourceEvidence,
  options: Record<string, unknown>,
) =>
  postMigrationJson<{
    success: boolean
    candidate_text: string
    candidate_sha256: string
    deployable_text?: string | null
    deployable_sha256?: string | null
    deployment_ready: boolean
  }>(`${prefix}/command-preview`, source, { options })

export const download = (
  source: SourceEvidence,
  options: Record<string, unknown>,
  kind: 'commands' | 'bundle',
  asBlob = false,
) =>
  postMigrationBlob(`${prefix}/${kind}`, source, {
    options,
  }, { desktopTransfer: !asBlob })
