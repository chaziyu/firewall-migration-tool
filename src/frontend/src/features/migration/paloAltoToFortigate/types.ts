export type ConfigurationRow = {
  key: string; family: string; source_scope: string; source_name: string; target_name: string; target_vdom: string
  settings: Array<[string, string[]]>; dependencies: string[]; render_disposition: string; blocking_reasons: string[]
}
export type FortiGateDraft = {
  digest: string
  configuration: ConfigurationRow[]
  decisions: Array<{ key: string; label: string; value?: string | number | null; choices?: string[] }>
  findings?: string[]
}
export type FortiGateArtifact = {
  artifact_id: string; _browser_ref?: string; commands: string[]; command_count: number; expires_at: number
  report: { plan_status: string; items: ConfigurationRow[] }
}
