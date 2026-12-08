import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence, MigrationStage } from '../types'

export type ASAFtdOptions = {
  source_context: string
  target_mode: 'new' | 'existing'
  manager_target: string
  domain_id: string
  domain_name: string
  fmc_api_version: string
  policy_name: string
  nat_policy_name: string
  target_device_id: string
  target_device_name: string
  zone_mapping?: Record<string, string>
  allow_default_route_egress?: boolean
}

export type ASAFtdPlanRow = {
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

export type ASAFtdRequirement = {
  key: string
  label: string
  value: unknown
  choices: string[]
}

export type ASAFtdReport = {
  items: ASAFtdPlanRow[]
  verification: string
  plan_status: string
  findings: Array<{ code: string; message: string }>
  [key: string]: unknown
}

export type ASAFtdReview = {
  options: ASAFtdOptions
  source_scopes: string[]
  draft: Record<string, unknown>
  requirements: ASAFtdRequirement[]
  report: ASAFtdReport
}

export type ASAFtdArtifact = {
  artifact_id: string
  files: Record<string, { content: string; sha256: string; byte_count: number }>
  report: ASAFtdReport
  [key: string]: unknown
}

export type ASAFtdWorkspace = {
  pairId: 'cisco_asa_to_cisco_ftd'
  sourceKey: string
  options: ASAFtdOptions
  targetSource?: DestinationEvidence | null
  review: ASAFtdReview | null
  approval: Record<string, unknown> | null
  artifact: ASAFtdArtifact | null
  stage: MigrationStage
}

export type ASAFtdSource = SourceEvidence
