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
  sortCol?: string | null
  sortAsc?: boolean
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
  fortigate: new Set(['addresses', 'source_inventory', 'policies']),
  palo_alto: new Set(['addresses', 'source_inventory', 'policies']),
  cisco_asa: new Set(['addresses', 'source_inventory', 'policies']),
  cisco_ftd: new Set(['policies']),
  checkpoint: new Set(['policies']),
  juniper_srx: new Set([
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
