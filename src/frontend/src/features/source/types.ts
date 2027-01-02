export type SourceVendor = string
export type CollectionField = { name: string; label: string; type: string; required?: boolean; default?: unknown; options?: string[] }
export type SourceVendorOption = {
  vendor_id: SourceVendor
  display_name: string
  file_extensions: string[]
  max_source_bytes?: number
  max_snapshot_bytes?: number
  live_collection?: boolean
  collection?: { method: string; connection_fields: CollectionField[] } | null
}
export type MigrationPairOption = {
  pair_id: string
  source_vendor: string
  target_vendor: string
  display_name: string
  api_prefix: string
  supported_formats: string[]
  supported_target_versions?: string[]
  export_available: boolean
  destination_aware_available: boolean
  deployment_available: boolean
  mapping_workflow?: string | null
  destination_comparison?: string | null
  execution_mode?: string | null
  activation_steps?: string[]
}
export type LifecycleBadge = {
  id: string
  text: string
  variant: 'allow' | 'warn' | 'deny' | 'info' | 'muted'
}

export type LifecycleRow = {
  label: string
  value: string
}

export type LifecycleRefreshParams = {
  vendor: 'fortigate' | 'palo_alto' | 'cisco_asa'
  model?: string
  firmware?: string
  version?: string
  exact?: boolean
}

export type LifecycleCardData = {
  id: string
  vendor: string
  title: string
  subtitle: string
  source_label: string
  snapshot_updated_at?: string
  data_freshness?: 'fresh' | 'partial' | 'stale' | 'offline' | string
  hardware_status?: string
  firmware_status?: string
  compatibility_status?: string
  last_successful_update?: string | null
  source_updates?: Record<string, { freshness: string; last_success_at: string | null }>
  field_verification?: Record<string, string>
  field_provenance?: Record<string, string | null>
  needs_live_refresh: boolean
  badge: LifecycleBadge
  rows: LifecycleRow[]
  refresh_params?: LifecycleRefreshParams
}

export type SourcePreviewData = {
  schema_version?: 2
  source_evidence?: import('../../storage/workspaceTypes').SourceEvidence
  source_vendor?: SourceVendor
  source_name?: string | null
  source_digest?: string
  evidence_id?: string | null
  analysis_cached?: boolean
  vendor?: string
  summary?: Record<string, unknown>
  sections?: Record<string, unknown>
  deferred_sections?: Record<string, number>
  [key: string]: unknown
}

export type WhereUsedCategory = {
  key: string
  label: string
  count: number
  columns: string[]
  rows: Record<string, unknown>[]
}

export type WhereUsedResponse = {
  success?: boolean
  vendor: string
  query: string
  query_type: 'ip' | 'cidr' | 'range' | 'name'
  resolved_objects: string[]
  total_matches: number
  categories: WhereUsedCategory[]
}

export type VpnInspectorFinding = {
  severity: 'critical' | 'warning' | 'info' | string
  code: string
  message: string
}

export type VpnInspectorRow = {
  health: 'healthy' | 'warning' | 'critical' | 'disabled' | string
  name: string
  vdom?: string
  scope?: string
  vpn_mode?: string
  remote_gateway?: string | null
  ike_version?: string | null
  tunnel_interface?: string | null
  zones?: string[]
  virtual_router?: string | null
  phase2_count?: number
  route_count?: number
  policy_count?: number
  finding_count?: number
  phase1?: Record<string, unknown>
  phase2?: Record<string, unknown>[]
  binding?: Record<string, unknown>
  routes?: Record<string, unknown>[]
  policies?: Record<string, unknown>[]
  nat_exposures?: Record<string, unknown>[]
  findings?: VpnInspectorFinding[]
  [key: string]: unknown
}

export type CertificateRow = {
  name: string
  store: string
  vdom?: string
  common_name: string
  san: string
  issuer: string
  not_before: string
  expires: string
  days_left: string
  status: 'Expired' | 'Expiring Soon' | 'Valid' | 'No PEM' | string
}

export type CertificateSummary = {
  total: number
  expired: number
  expiring_soon: number
  valid: number
  no_pem: number
}

export type ExposureTarget = {
  ip: string
  port: number
  protocol: string
}

export type ExposureFinding = {
  interface: string
  vdom?: string
  scope?: string
  ip: string
  protocols: string[]
  display_protocols?: string[]
  note: string
  restricted: boolean
  severity: 'critical' | 'warn' | string
  targets?: ExposureTarget[]
}

export type ExposureProbeResult = {
  interface: string
  ip: string
  port: number
  protocol: string
  config_severity: string
  status: 'open' | 'refused' | 'filtered' | string
  detail: string
}

export type ExposureProbeResponse = {
  success?: boolean
  vendor: string
  open_count: number
  total: number
  results: ExposureProbeResult[]
}

export type PostureInfo = {
  internet: string
  internet_sub: string
  disk: string
  disk_sub: string
}

export type HygieneIssue = {
  finding: string
  target: string
  details: string
  severity: string
  tone: 'danger' | 'warn' | string
}

export type UnusedObjectRow = {
  category: string
  name: string
  scope: string
  value: string
}

export type HygieneAnalysis = {
  unused_objects: UnusedObjectRow[]
  hygiene_issues: HygieneIssue[]
  counts: {
    unused: number
    disabled: number
    broad: number
    extra: number
  }
  cleanup_cli: string
}

export type QuickAuditFinding = {
  severity: 'High' | 'Medium' | 'Info' | string
  category: string
  count: number
  details: string
  summary?: string
  affected_items?: string[]
}

export type QuickAuditSummary = {
  findings: QuickAuditFinding[]
  high_count: number
  med_count: number
  info_count: number
}

export type OverviewAssessment = {
  success: boolean
  vendor: string
  source_digest: string
  evidence_id?: string | null
  exposure: ExposureFinding[]
  exposure_coverage?: 'limited' | 'unavailable'
  posture: PostureInfo
}

export type InboundNatRisk = {
  severity: string
  name: string
  vdom: string
  interface: string
  ip: string
  mapped_ip: string
  mapping: string
  services: string
  policies: string
  note: string
}

export type SecurityAuditResponse = {
  success?: boolean
  vendor: string
  certificates: CertificateRow[]
  certificate_summary: CertificateSummary
  exposure: ExposureFinding[]
  exposure_coverage?: 'limited' | 'unavailable'
  posture: PostureInfo
  hygiene: HygieneAnalysis
  inbound_nat_risks?: InboundNatRisk[]
  quick_audit: QuickAuditSummary
}

export type PmStatus = 'Pass' | 'Warn' | 'Fail' | 'Info' | string

export type PmChecklistRow = {
  no: string
  category: string
  task: string
  status: PmStatus
  finding: string
  guidance: string
}

export type PmChecklistSummary = {
  pass: number
  warn: number
  fail: number
  info: number
  total: number
}

export type PmLegendItem = {
  label: string
  variant: 'success' | 'info' | 'warn' | 'danger' | string
}

export type PmChecklistResponse = {
  success?: boolean
  vendor: string
  vendor_label: string
  hostname: string
  subtitle: string
  rows: PmChecklistRow[]
  summary: PmChecklistSummary
  legend?: PmLegendItem[]
}

export type PolicyLookupRequest = {
  vdom?: string
  scope?: string
  policy_type?: 'security' | 'nat'
  src_iface?: string
  dst_iface?: string
  src_zone?: string
  dst_zone?: string
  src_addr: string
  dst_addr: string
  dst_port?: string
  protocol?: string
  src_user?: string
}

export type PolicyMatchRecord = Record<string, string | number | undefined>

export type PolicyLookupResponse = {
  success?: boolean
  vendor: string
  policy_type?: string
  matched: boolean
  action: string
  reason: string
  match: PolicyMatchRecord | null
  shadowed: PolicyMatchRecord[]
}

export type RouteLookupRequest = {
  dest_ip: string
  vrf?: number
  context?: string
  routing_instance?: string
  gateway_context?: string
  vdom?: string
  virtual_router?: string
}

export type RouteCandidate = {
  vrf?: number
  member_priority?: number | null
  gateway_context?: string | null
  scope?: string | null
  configured_priority?: number | string | null
  vdom?: string
  virtual_router?: string
  routing_instance?: string
  context?: string | null
  type: string
  route_name?: string
  route_id?: number | string
  destination: string
  prefix_len: number
  gateway?: string
  next_hop?: string
  interface: string
  distance?: number
  priority?: number
  ad?: number
  metric?: number
  preference?: number | null
  next_hop_state?: string
  next_hop_evidence?: { address: string; prefix: string; interface: string }[]
  effective_state?: string
  source_path?: string | null
  comment?: string
}

export type RouteLookupResponse = {
  success?: boolean
  vendor: string
  valid: boolean
  dest_ip?: string
  winner?: RouteCandidate | null
  candidates?: RouteCandidate[]
  best_candidates?: RouteCandidate[]
  multiple_contexts?: boolean
  ambiguous?: boolean
  dynamic_routing?: boolean
  unresolved_routes?: string[]
  active_policy_routes?: number
  candidate_interfaces?: string[]
  virtual_routers?: string[]
  selection_status?: string
  routing_instance_filter?: string | null
  warning?: string
  vdoms?: string[]
  error?: string
}

export type PacketTraceRequest = {
  context?: string
  ingress_interface?: string
  src_ip: string
  dst_ip: string
  dst_port?: string
  protocol?: string
  vdom?: string
  virtual_router?: string
  scope?: string
  check_return?: boolean
}

export type PacketTraceStep = {
  step: string
  stage: string
  outcome: string
  details: string
  tone: 'info' | 'success' | 'warn' | 'danger' | string
}

export type PacketTraceVip = {
  name: string
  external_ip?: string | null
  mapped_ips: string[]
  interface: string
  scope: string
  protocol: string
  external_port?: string | null
}

export type PacketTraceResponse = {
  trace_context?: string | null
  ingress_name?: string | null
  egress_name?: string | null
  translated_destination?: string | null
  source_nat_candidate?: string | null
  reverse_dnat?: string | null
  reverse_snat?: string | null
  egress_candidates?: string[]
  sdwan_zones?: string[]
  policy_identity?: { id?: string; name: string; scope?: string | null } | null
  ingress_candidates?: string[]
  ingress_basis?: 'vip_binding' | 'selected' | 'reverse_route'
  policy_verdict?: 'ALLOW' | 'DENY'
  vip_candidates?: PacketTraceVip[]
  reverse_vips?: PacketTraceVip[]
  trace_vdom?: string | null
  success?: boolean
  vendor: string
  valid: boolean
  verdict?: string
  src?: string
  dst?: string
  ingress?: string
  egress?: string
  policy?: string
  nat?: string
  return_path?: string
  steps?: PacketTraceStep[]
  warnings?: string[]
  error?: string
}

export type ConfigDiffField = { field: string; before: string | null; after: string | null }

export type ConfigDiffRow = {
  id?: string
  category?: string
  scope?: string
  object_type?: string
  fields?: ConfigDiffField[]
  ambiguous_identity?: boolean
  change: 'Added' | 'Modified' | 'Removed' | string
  item: string
  details: string
  change_type: 'added' | 'modified' | 'removed' | string
}

export type ConfigDiffDomain = {
  name: string
  count: number
  rows: ConfigDiffRow[]
}

export type ConfigDiffResponse = {
  success?: boolean
  vendor: string
  before_name: string
  after_name: string
  has_diff: boolean
  summary: {
    added: number
    modified: number
    removed: number
    moved?: number
    review?: number
    total: number
  }
  domains: ConfigDiffDomain[]
  coverage?: string[]
  mode?: string
  warning?: string
  truncated?: boolean
}

export type SslToIpsecPolicyRow = {
  id: string
  name: string
  status: string
  srcintf: string
  dstintf: string
  srcaddr: string
  dstaddr: string
  service: string
  action: string
  nat: string
  schedule: string
  groups: string
  users: string
  profiles: string
}

export type SslToIpsecGuiRow = {
  parameter: string
  recommended_value: string
  notes: string
}

export type SslToIpsecClientRow = {
  setting: string
  value: string
}

export type SslToIpsecCutoverRow = {
  step: string
  phase: string
  action: string
}

export type SslToIpsecOverrides = {
  tunnel_name?: string
  wan_intf?: string
  primary_pool?: string
  primary_group?: string
  policy_ids?: string[]
}

export type SslToIpsecResponse = {
  migration_options?: { wan_intf: string[]; primary_pool: string[]; primary_group: string[] }
  target_settings?: { tunnel_name: string; wan_intf: string; primary_pool: string; primary_group: string }
  source_policies?: SslToIpsecPolicyRow[]
  unresolved_settings?: string[]
  success?: boolean
  has_ssl_vpn: boolean
  vdom: string | null
  vdoms: string[]
  model: string
  firmware: string
  servercert?: string
  is_factory_cert?: boolean
  require_client_cert?: boolean
  auth_mode?: 'saml' | 'cert' | 'eap' | string
  auth_label?: string
  wan_intf?: string
  listen_interfaces?: string[]
  primary_pool?: string
  ip_pools?: string[]
  portals_count?: number
  ssl_policies_count?: number
  referenced_groups?: string[]
  warnings?: string[]
  infos?: string[]
  ssl_policies?: SslToIpsecPolicyRow[]
  gui_rows?: SslToIpsecGuiRow[]
  cli_draft?: string
  forticlient_rows?: SslToIpsecClientRow[]
  cutover_rows?: SslToIpsecCutoverRow[]
}

export type SanitizeMode = 'secrets_only' | 'identifiers_only' | 'full_anonymize'

export type SanitizeCounts = {
  secrets: number
  certificates: number
  public_ips: number
  private_ips: number
  hostnames: number
  serials: number
  usernames: number
  domains: number
  comments: number
  keywords: number
}

export type SanitizeRequestOptions = {
  mode: SanitizeMode
  shift_private_ips: boolean
  mask_comments: boolean
  custom_keywords: string
}

export type SanitizeResponse = {
  success: boolean
  vendor: 'fortigate' | 'palo_alto' | string
  mode: SanitizeMode
  filename: string
  output_filename: string
  sanitized_text: string
  total_lines: number
  diff_lines: string[]
  diff_truncated: boolean
  counts: SanitizeCounts
  mapping: Record<string, Record<string, string>>
  warnings: string[]
  parser_valid: boolean
  pre_redacted: boolean
}

export type PortableCliSecretMode = 'comment_todo' | 'omit' | 'redact_marker'

export type PortableCliRisk = 'safe' | 'warn' | 'model_dependent' | 'danger'

export type PortableCliCategory = {
  id: string
  label: string
  description: string
  risk: PortableCliRisk
  default_selected: boolean
  section_count: number
  entry_count: number
}

export type PortableCliBlock = {
  id: string
  label: string
  risk: PortableCliRisk
  sections: string[]
  entry_count: number
  line_count: number
  secret_count: number
  cli_text: string
}

export type PortableCliSkippedSecret = {
  vdom: string
  section: string
  object_name: string
  key: string
}

export type PortableCliRequestOptions = {
  categories?: string[]
  secret_mode: PortableCliSecretMode
  vdoms?: string[]
  strip_vdom_wrapper: boolean
  interface_map: Record<string, string>
}

export type PortableCliResponse = {
  success: boolean
  vendor: 'fortigate'
  filename: string
  output_filename: string
  secret_mode: PortableCliSecretMode
  has_vdom_wrapper: boolean
  vdoms: string[]
  discovered_interfaces: string[]
  available_categories: PortableCliCategory[]
  blocks: PortableCliBlock[]
  combined_cli: string
  combined_line_count: number
  skipped_secrets: PortableCliSkippedSecret[]
  warnings: string[]
}
