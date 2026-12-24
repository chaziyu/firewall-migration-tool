import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence, MigrationStage } from '../types'

export type CPFGOptions = {
  source_domain: string
  source_gateway?: string
  gaia_gateway?: string
  policy_package: string
  access_layer: string
  target_vdom: string
  target_version: string
  interface_mapping?: Record<string, string>
  zone_mapping?: Record<string, string>
}

export type CPFGPlanRow = {
  key: string
  family: string
  source_scope: string
  source_name: string
  target_name: string
  settings: Record<string, unknown>
  dependencies: string[]
  blockers: string[]
  render_disposition: string
}

export type CPFGRequirement = {
  key: string
  label: string
  value: unknown
  choices: string[]
}

export type CPFGReport = {
  items: CPFGPlanRow[]
  plan_status: string
  findings: Array<{ code: string; message: string }>
  [key: string]: unknown
}

export type CPFGReview = {
  options: CPFGOptions
  source_scopes: string[]
  draft: Record<string, unknown>
  requirements: CPFGRequirement[]
  report: CPFGReport
}

export type CPFGArtifact = {
  artifact_id: string
  command_text: string
  command_count: number
  command_sha256: string
  report: CPFGReport
  [key: string]: unknown
}

export type CPFGWorkspace = {
  pairId: 'checkpoint_to_fortigate'
  sourceKey: string
  options: CPFGOptions
  targetSource?: DestinationEvidence | null
  review: CPFGReview | null
  approval: Record<string, unknown> | null
  artifact: CPFGArtifact | null
  stage: MigrationStage
}

export type CPFGSource = SourceEvidence
