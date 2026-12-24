import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence, MigrationStage } from '../types'

export type CPPANOptions = {
  source_domain: string
  source_gateway?: string
  gaia_gateway?: string
  policy_package: string
  access_layer: string
  target_vsys: string
  virtual_router: string
  target_version: string
  interface_mapping?: Record<string, string>
  zone_mapping?: Record<string, string>
}

export type CPPANPlanRow = {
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

export type CPPANRequirement = {
  key: string
  label: string
  value: unknown
  choices: string[]
}

export type CPPANReport = {
  items: CPPANPlanRow[]
  plan_status: string
  findings: Array<{ code: string; message: string }>
  [key: string]: unknown
}

export type CPPANReview = {
  options: CPPANOptions
  source_scopes: string[]
  draft: Record<string, unknown>
  requirements: CPPANRequirement[]
  report: CPPANReport
}

export type CPPANArtifact = {
  artifact_id: string
  command_text: string
  command_count: number
  command_sha256: string
  report: CPPANReport
  [key: string]: unknown
}

export type CPPANWorkspace = {
  pairId: 'checkpoint_to_palo_alto'
  sourceKey: string
  options: CPPANOptions
  targetSource?: DestinationEvidence | null
  review: CPPANReview | null
  approval: Record<string, unknown> | null
  artifact: CPPANArtifact | null
  stage: MigrationStage
}

export type CPPANSource = SourceEvidence
