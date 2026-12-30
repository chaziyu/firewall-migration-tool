import type { SourcePreviewData } from '../source/types'

export type Finding = Record<string, unknown>

export type OverviewMetric = {
  label: string
  value: number | null
  section?: string
  objectSection?: string
  tone?: string
}

export type SectionViewState = {
  search: string
  searchCol?: string
  checkpointContext?: string
  sortCol?: string | null
  sortAsc?: boolean
}

export type SectionViewUpdate = Partial<SectionViewState> & {
  columns?: string[]
}

export interface SourceReportProps {
  data: SourcePreviewData
  activeSection?: string
  onSectionChange?: (section: string) => void
  excelProfile?: 'fast' | 'full'
  onExcelProfileChange?: (value: 'fast' | 'full') => void
  exporting?: boolean
  exportStatus: string
  onDismissExportStatus?: () => void
  exportError?: string | null
  onExport?: () => void
  liveDeviceAccess?: boolean
  initialSection?: string
  allowMigration?: boolean
  onOpenPortableCli?: () => void
}

export const EMPTY_ROWS: Finding[] = []
export const EMPTY_TOPOLOGY_IDS = new Set<string>()
export const EMPTY_ADDRESS_KINDS: string[] = []
export const SORT_COLLATOR = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })

export const VENDOR_DISPLAY_NAMES: Record<string, string> = {
  fortigate: 'FortiGate FortiOS',
  palo_alto: 'Palo Alto PAN-OS',
  cisco_asa: 'Cisco ASA',
  cisco_ftd: 'Cisco FTD / FMC',
  juniper_srx: 'Juniper SRX Junos',
  checkpoint: 'Check Point',
}

const DEFERRED_SECTIONS_BY_VENDOR: Record<string, ReadonlySet<string>> = {
  fortigate: new Set(['addresses', 'address_groups', 'services', 'source_inventory', 'policies', 'certificates',
    'profile_groups', 'ips_sensors', 'antivirus_profiles', 'webfilter_profiles', 'dnsfilter_profiles', 'application_lists', 'ssl_ssh_profiles', 'file_filter_profiles', 'emailfilter_profiles', 'voip_profiles', 'waf_profiles', 'dlp_profiles', 'proxy_policies']),
  palo_alto: new Set(['addresses', 'source_inventory', 'policies', 'unresolved_references', 'certificates',
    'security_profile_groups', 'vulnerability_profiles', 'antivirus_profiles', 'anti_spyware_profiles', 'url_filtering_profiles', 'wildfire_profiles', 'file_blocking_profiles', 'data_filtering_profiles', 'dos_protection_profiles', 'decryption_profiles', 'default_security_rules', 'decryption_rules', 'dos_rules']),
  cisco_asa: new Set(['addresses', 'source_inventory', 'policies', 'extraction_coverage']),
  cisco_ftd: new Set(['addresses', 'address_groups', 'policies', 'source_inventory', 'extraction_coverage', 'unresolved_references', 'generated_objects', 'inspection_policies',
    'security_intelligence', 'url_objects', 'archived_vpn_evidence', 'archived_ha_evidence',
    'archived_interface_evidence', 'archived_acl_evidence', 'archived_object_evidence', 'archived_platform_evidence', 'system_settings', 'fmc_coverage',
    'fmc_system_configuration', 'fmc_protocol_inspection', 'fmc_interface_settings', 'fmc_routing_settings',
    'intrusion_policies', 'network_analysis_policies', 'variable_sets',
    'dns_policies', 'file_policies', 'decryption_policies',
    'security_intelligence_policies', 'access_control_policies', 'prefilter_policies',
    'prefilter_rules', 'identity_policies', 'realms', 'fmc_users', 'realm_user_groups', 'realm_users', 'local_realm_users',
    'url_categories', 'security_zones', 'ra_vpn_policies',
    'ra_vpn_connection_profiles', 'group_policies', 'ike_policies',
    'ipsec_proposals', 'access_control_logging_settings', 'intrusion_rule_overrides', 'address_pools',
    'vpn_policy_settings', 'network_discovery', 'rule_classifications', 'external_ca_metadata', 'file_lists', 'geolocation_configuration', 'url_reputation', 'inspection_settings',
  ]),
  checkpoint: new Set(['policies', 'addresses', 'address_groups', 'services', 'service_groups', 'nat', 'checkpoint_vpn_inspector', 'source_inventory', 'extraction_coverage']),
  juniper_srx: new Set([
    'extraction_coverage',
    'services',
    'service_groups',
    'idp_rules',
    'utm_profiles',
    'juniper_firewall_filters',
    'juniper_nat_pools',
    'juniper_dhcp_pools',
    'addresses',
    'address_groups',
    'source_inventory',
    'policies',
    'effective_objects',
    'inheritance',
    'group_inheritance',
    'detailed_provenance',
  ]),
}

export const isDeferredVendor = (
  vendor: string | undefined,
): vendor is 'fortigate' | 'palo_alto' | 'juniper_srx' | 'cisco_asa' | 'cisco_ftd' | 'checkpoint' =>
  Boolean(vendor && vendor in DEFERRED_SECTIONS_BY_VENDOR)

export const canFetchDeferredSection = (vendor: string | undefined, key: string) =>
  Boolean(vendor && DEFERRED_SECTIONS_BY_VENDOR[vendor]?.has(key))
