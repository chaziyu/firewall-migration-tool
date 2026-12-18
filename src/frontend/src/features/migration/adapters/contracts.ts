import type { ExportDownload } from '../../../platform/desktop/transfers'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import type { DestinationEvidence } from '../types'

export type UnifiedFieldRole =
  | 'target_interface'
  | 'target_zone'
  | 'nameif'
  | 'security_level'
  | 'unit'
  | 'value'

export type UnifiedMatchField = {
  key: string
  label: string
  scope?: string
  value: string
  /** False allows unrelated dependency-complete items to be exported. */
  required?: boolean
  /** False prevents generic defaults for explicit engineer evidence. */
  autoSuggest?: boolean
  autoFilled?: boolean
  suggestionReason?: string
  placeholder?: string
  choices?: string[]
  /** 'global' = top-level target settings (VDOM/VR/mode), 'mapping' = per-interface/zone row */
  groupKind?: 'global' | 'mapping'
  sourceName?: string
  fieldRole?: UnifiedFieldRole
}

export type UnifiedMappingColumn = {
  role: UnifiedFieldRole
  label: string
}

export type UnifiedMappingRow = {
  id: string
  sourceName: string
  scope?: string
  fields: Partial<Record<UnifiedFieldRole, UnifiedMatchField>>
}

export type UnifiedScopeFamily = {
  family: string
  label: string
  ready: number
  needsMapping: number
  manual: number
  referenceOnly?: number
  total: number
}

export type ReviewClassification = 'Ready' | 'Needs input' | 'Manual' | 'Reference only'

export type UnifiedResultItem = {
  reviewClassification?: ReviewClassification
  reviewGroup?: { family: string; name: string }
  sourceRecordCount?: number
  category: string
  family: string
  sourceName: string
  targetName: string
  scope?: string
  disposition: string
  detail: string
  attributes?: Record<string, unknown>
  commands?: string[]
}

export type UnifiedSummaryFamily = {
  family: string
  label: string
  count: number
}

export type UnifiedExcludedReason = {
  label: string
  count: number
  reason: string
}

export type UnifiedDownloadItem = {
  id: string
  label: string
  filename: string
  primary?: boolean
  download: (asBlob?: boolean) => Promise<ExportDownload>
}

export type UnifiedPreparedState = {
  pairId: string
  targetLabel: string
  fields: UnifiedMatchField[]
  scopeFamilies: UnifiedScopeFamily[]
  readyCount: number
  blockedCount: number
  manualCount: number
  totalCount: number
  raw: unknown
  reviewItems?: UnifiedResultItem[]
}

export type UnifiedConversionResult = {
  pairId: string
  targetLabel: string
  status: 'READY' | 'PARTIAL' | 'NO_CHANGES'
  statusLabel: string
  convertedFamilies: UnifiedSummaryFamily[]
  convertedItems: UnifiedResultItem[]
  convertedTotal: number
  excludedCount: number
  excludedReasons: UnifiedExcludedReason[]
  excludedItems: UnifiedResultItem[]
  selectedCategories?: string[]
  commandCount: number
  commandPreview: string
  downloads: UnifiedDownloadItem[]
}

export type MigrationPrepareRequest = {
  pairId: string
  meta: UnifiedPairMeta
  source: SourceEvidence
  matchValues: Record<string, string>
  targetSource?: SourceEvidence | null
  destination?: DestinationEvidence | null
}

export type MigrationExecuteRequest = {
  pairId: string
  meta: UnifiedPairMeta
  source: SourceEvidence
  prepared: UnifiedPreparedState
  matchValues: Record<string, string>
  targetSource?: SourceEvidence | null
  destination?: DestinationEvidence | null
  selectedCategories?: string[]
}

export interface MigrationAdapter {
  prepare(request: MigrationPrepareRequest): Promise<UnifiedPreparedState>
  execute(request: MigrationExecuteRequest): Promise<UnifiedConversionResult>
}

export type UnifiedPairMeta = {
  id: string
  sourceVendor: 'fortigate' | 'palo_alto' | 'cisco_asa' | 'checkpoint'
  targetVendor: string
  targetLabel: string
  baseline: string
  format: string
  destinationComparison?: string | null
  executionMode?: string | null
  activationSteps?: string[]
  targetUploadAvailable?: boolean
  selectiveAvailable?: boolean
}

export const UNIFIED_PAIR_CATALOG: UnifiedPairMeta[] = [
  { id: 'fortigate_to_palo_alto', sourceVendor: 'fortigate', targetVendor: 'palo_alto', targetLabel: 'Palo Alto PAN-OS', baseline: 'PAN-OS 11.1', format: '.set' },
  { id: 'fortigate_to_cisco_asa', sourceVendor: 'fortigate', targetVendor: 'cisco_asa', targetLabel: 'Cisco ASA', baseline: 'ASA 9.20', format: '.cfg' },
  { id: 'fortigate_to_juniper_srx', sourceVendor: 'fortigate', targetVendor: 'juniper_srx', targetLabel: 'Juniper SRX', baseline: 'Junos 25.2R1', format: '.set' },
  { id: 'fortigate_to_checkpoint', sourceVendor: 'fortigate', targetVendor: 'checkpoint', targetLabel: 'Check Point R81', baseline: 'R81.10 / API 1.8.1', format: '.json + .clish' },
  { id: 'palo_alto_to_fortigate', sourceVendor: 'palo_alto', targetVendor: 'fortigate', targetLabel: 'FortiGate FortiOS', baseline: 'FortiOS 7.4.6', format: '.conf' },
  { id: 'palo_alto_to_juniper_srx', sourceVendor: 'palo_alto', targetVendor: 'juniper_srx', targetLabel: 'Juniper SRX', baseline: 'Junos 25.2R1', format: '.set' },
  { id: 'palo_alto_to_cisco_asa', sourceVendor: 'palo_alto', targetVendor: 'cisco_asa', targetLabel: 'Cisco ASA', baseline: 'ASA 9.20', format: '.cfg' },
  { id: 'palo_alto_to_checkpoint', sourceVendor: 'palo_alto', targetVendor: 'checkpoint', targetLabel: 'Check Point R81', baseline: 'R81.10 / API 1.8.1', format: '.json + .clish' },
  { id: 'palo_alto_to_cisco_ftd', sourceVendor: 'palo_alto', targetVendor: 'cisco_ftd', targetLabel: 'Cisco FTD (FMC)', baseline: 'FMC 7.7.0', format: '.json + .sh' },
  { id: 'cisco_asa_to_fortigate', sourceVendor: 'cisco_asa', targetVendor: 'fortigate', targetLabel: 'FortiGate FortiOS', baseline: 'FortiOS 7.4.6', format: '.conf' },
  { id: 'cisco_asa_to_palo_alto', sourceVendor: 'cisco_asa', targetVendor: 'palo_alto', targetLabel: 'Palo Alto PAN-OS', baseline: 'PAN-OS 11.1', format: '.set' },
  { id: 'cisco_asa_to_cisco_ftd', sourceVendor: 'cisco_asa', targetVendor: 'cisco_ftd', targetLabel: 'Cisco FTD (FMC)', baseline: 'FMC 7.7.0', format: '.json + .sh' },
  { id: 'checkpoint_to_palo_alto', sourceVendor: 'checkpoint', targetVendor: 'palo_alto', targetLabel: 'Palo Alto PAN-OS', baseline: 'PAN-OS 11.1', format: '.set' },
  { id: 'checkpoint_to_fortigate', sourceVendor: 'checkpoint', targetVendor: 'fortigate', targetLabel: 'FortiGate FortiOS', baseline: 'FortiOS 7.4.6', format: '.conf' },
]

export const FAMILY_LABELS: Array<[string, string[]]> = [
  ['Interfaces & Zones', ['interface', 'zone', 'vlan', 'virtual_router', 'vsys', 'vdom', 'management_interface', 'loopback', 'aggregate']],
  ['Objects', ['address', 'address_group', 'network_object', 'network_group', 'wildcard_fqdn', 'wildcard_fqdns', 'fqdn']],
  ['Services', ['service', 'service_group', 'service_category', 'service_categories', 'application', 'application_group']],
  ['Policies', ['security_rule', 'security_policy', 'policy', 'access_rule', 'acl', 'access_policy']],
  ['NAT', ['nat_rule', 'nat_policy', 'nat', 'vip', 'vip_group', 'ip_pool', 'central_snat', 'source_nat', 'destination_nat']],
  ['Routing', ['static_route', 'route', 'routing', 'sdwan', 'policy_route', 'router_settings']],
  ['VPN', ['ipsec', 'vpn', 'ike', 'ssl_vpn', 'ike_gateway', 'ipsec_tunnel']],
  ['Schedules', ['schedule', 'schedule_group']],
  ['Security Profiles', ['ips_settings', 'protocol_options', 'waf_profile', 'security_profile', 'antivirus', 'webfilter', 'dnsfilter', 'profile_group', 'session_helper']],
  ['Authentication', ['user', 'users/admin', 'user_group', 'admin', 'ssl_vpn_host_check_software', 'ldap', 'radius', 'tacacs', 'saml', 'auth', 'identity']],
  ['System', ['system', 'source_section', 'source_sections', 'metadata', 'hardware', 'management_profile']],
]

export type PlanItemLike = {
  item_key?: string
  key?: string
  dependencies?: string[]
  family?: string
  source_object_type?: string
  source_kind?: string
  render_disposition?: string
  status?: string
  operation?: string | null
  source_name?: string | null
  source_policy_id?: number | string | null
  target_name?: string | null
  source_vdom?: string | null
  source_scope?: string | null
  target_scope?: string | null
  target_vdom?: string | null
  target_vsys?: string | null
  settings?: Record<string, unknown> | Array<[string, string[]]>
  configuration?: Record<string, unknown>
  commands?: string[]
  blockers?: string[]
  blocking_reasons?: string[]
  render_blockers?: string[]
  readiness?: string
  review_classification?: string
  review_reason?: string
  review_usage?: string
  review_consumers?: string[]
  review_group?: { family: string; name: string }
  source_path?: string
  source_line?: number
  parent_objects?: string[]
  extraction_status?: string
  plan_item_keys?: string[]
  reasons?: string[]
  warnings?: string[]
  export_category?: string
  reason?: string
}

export type GenericRequirementInput = {
  key: string
  label?: string
  source_vdom?: string | null
  source_kind?: string | null
  source_name?: string
  target_field?: string
  value?: unknown
  choices?: string[]
}

export const PA_FG_DEFAULT_OPTIONS = {
  source_scope: '',
  vdom: 'root',
  interfaces: {},
  zones: {},
  routers: {},
  profile: {},
  timezone: '',
  policy_settings: {},
}
