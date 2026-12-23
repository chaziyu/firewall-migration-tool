import type { LifecycleCardData, SourcePreviewData } from '../../source/types'
import { extendedSystemOverviewItems } from '../presentation/systemOverview.ts'
import type { CveRecord } from './cveApi'

export type VendorCveMapping = {
  vendorId: string
  vendorLabel: string
  monitorVendorId: string
  preferredProduct: string
  keywords: string[]
}

export const VENDOR_CVE_MAPPINGS: Record<string, VendorCveMapping> = {
  fortigate: {
    vendorId: 'fortigate',
    vendorLabel: 'Fortinet',
    monitorVendorId: 'fortinet',
    preferredProduct: 'FortiOS',
    keywords: ['fortios', 'fortigate'],
  },
  palo_alto: {
    vendorId: 'palo_alto',
    vendorLabel: 'Palo Alto Networks',
    monitorVendorId: 'palo-alto',
    preferredProduct: 'PAN-OS',
    keywords: ['pan-os', 'panos'],
  },
  juniper_srx: {
    vendorId: 'juniper_srx',
    vendorLabel: 'Juniper Networks',
    monitorVendorId: 'juniper',
    preferredProduct: 'Junos OS',
    keywords: ['junos os', 'junos', 'srx'],
  },
  checkpoint: {
    vendorId: 'checkpoint',
    vendorLabel: 'Check Point',
    monitorVendorId: 'checkpoint',
    preferredProduct: 'Check Point',
    keywords: [],
  },
  cisco_asa: {
    vendorId: 'cisco_asa',
    vendorLabel: 'Cisco',
    monitorVendorId: 'cisco',
    preferredProduct: 'ASA',
    keywords: ['adaptive security appliance', ' asa', 'asa ', 'asa/ftd', 'asa software'],
  },
  cisco_ftd: {
    vendorId: 'cisco_ftd',
    vendorLabel: 'Cisco',
    monitorVendorId: 'cisco',
    preferredProduct: 'FTD',
    keywords: ['threat defense', ' ftd', 'ftd ', 'firepower threat defense'],
  },
}

export type CveSeverityFilter = 'all' | 'critical' | 'high' | 'medium' | 'low' | 'unknown'
export type CveSortColumn = 'id' | 'title' | 'cvss' | 'date'

export function getVendorCveMapping(vendor: string | undefined): VendorCveMapping | null {
  if (!vendor) return null
  return VENDOR_CVE_MAPPINGS[vendor] ?? null
}

export function isSafeHttpsUrl(value: string | null | undefined): boolean {
  if (!value) return false
  try {
    const parsed = new URL(value)
    return parsed.protocol === 'https:' && Boolean(parsed.hostname)
  } catch {
    return false
  }
}

export function recordActivityDate(record: CveRecord): string {
  return record.activityAt || record.cvePublished || record.published || ''
}

function dateDayOrdinal(dateText: string): number {
  const day = dateText.slice(0, 10)
  if (/^\d{4}-\d{2}-\d{2}$/.test(day)) {
    return Number(day.replaceAll('-', ''))
  }
  return 0
}

const SHORT_DATE_FORMAT = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  timeZone: 'UTC',
})

export function formatCveDate(record: CveRecord): string {
  const raw = recordActivityDate(record)
  if (!raw) return '—'
  const parsed = new Date(raw)
  if (Number.isNaN(parsed.getTime())) return raw.slice(0, 10) || '—'
  return SHORT_DATE_FORMAT.format(parsed)
}

export function cvssToneClass(score: number | null): string {
  if (score === null) return 'inventory-tone-muted'
  if (score >= 9.0) return 'inventory-tone-deny'
  if (score >= 7.0) return 'inventory-tone-warn'
  return ''
}

export function matchesSeverity(score: number | null, severity: CveSeverityFilter): boolean {
  if (severity === 'all') return true
  if (severity === 'unknown') return score === null
  if (score === null) return false
  if (severity === 'critical') return score >= 9.0
  if (severity === 'high') return score >= 7.0 && score < 9.0
  if (severity === 'medium') return score >= 4.0 && score < 7.0
  return score < 4.0
}

export function matchesProduct(record: CveRecord, mapping: VendorCveMapping, mode: 'preferred' | 'all'): boolean {
  if (mode === 'all' || mapping.keywords.length === 0) return true
  const haystack = ` ${record.productLabel || ''} ${record.title || ''} `.toLowerCase()
  return mapping.keywords.some((keyword) => haystack.includes(keyword))
}

export function compareCvesDefault(a: CveRecord, b: CveRecord): number {
  const dateDiff = dateDayOrdinal(recordActivityDate(b)) - dateDayOrdinal(recordActivityDate(a))
  if (dateDiff !== 0) return dateDiff
  const aHas = typeof a.cvss === 'number'
  const bHas = typeof b.cvss === 'number'
  if (aHas !== bHas) return aHas ? -1 : 1
  if (aHas && bHas && b.cvss !== a.cvss) return b.cvss! - a.cvss!
  return a.id.localeCompare(b.id)
}

export function filterAndSortCves(
  records: CveRecord[],
  mapping: VendorCveMapping,
  options: {
    productMode: 'preferred' | 'all'
    severity: CveSeverityFilter
    query: string
    sortCol: CveSortColumn
    sortAsc: boolean
  },
): CveRecord[] {
  const q = options.query.trim().toLowerCase()
  const filtered = records.filter((record) => {
    if (record.vendorId !== mapping.monitorVendorId) return false
    if (!matchesProduct(record, mapping, options.productMode)) return false
    if (!matchesSeverity(record.cvss, options.severity)) return false
    if (!q) return true
    return (
      record.id.toLowerCase().includes(q)
      || record.title.toLowerCase().includes(q)
      || (record.productLabel || '').toLowerCase().includes(q)
    )
  })
  return filtered.sort((a, b) => {
    if (options.sortCol === 'date') {
      return options.sortAsc ? -compareCvesDefault(a, b) : compareCvesDefault(a, b)
    }
    if (options.sortCol === 'cvss') {
      const aHas = typeof a.cvss === 'number'
      const bHas = typeof b.cvss === 'number'
      if (aHas !== bHas) return aHas ? -1 : 1
      if (aHas && bHas && a.cvss !== b.cvss) {
        return options.sortAsc ? a.cvss! - b.cvss! : b.cvss! - a.cvss!
      }
      return compareCvesDefault(a, b)
    }
    if (options.sortCol === 'title') {
      const cmp = a.title.localeCompare(b.title)
      return options.sortAsc ? cmp : -cmp
    }
    const cmp = a.id.localeCompare(b.id)
    return options.sortAsc ? cmp : -cmp
  })
}

export function detectedFirmwareVersion(
  data: SourcePreviewData,
  activeLifecycle: LifecycleCardData | null,
): string | null {
  const items = extendedSystemOverviewItems(data, null, activeLifecycle)
  const item = items.find((entry) => entry.label === 'Firmware Version' || entry.label === 'Software Version')
  return item?.value ?? null
}
