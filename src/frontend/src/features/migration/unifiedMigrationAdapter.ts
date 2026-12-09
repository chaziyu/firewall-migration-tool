import { postJson } from '../../api/client'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { buildPlan, downloadBundle, downloadCommands } from './migrationApi'
import { draftDependencies, readyConfigurationKeys, readyDecisionKeys } from './reviewDrafts'
import type { DecisionDocument, ReviewData } from './reviewTypes'
import type { DraftRow, MigrationDraft } from './types'
import * as cpFgApi from './checkpointToFortigate/migrationApi'
import { approvalSelection as cpFgApprovalSelection } from './checkpointToFortigate/reviewSelection'
import * as cpPaApi from './checkpointToPaloAlto/migrationApi'
import { approvalSelection as cpPaApprovalSelection } from './checkpointToPaloAlto/reviewSelection'
import * as asaFtdApi from './ciscoAsaToCiscoFtd/migrationApi'
import { approvalSelection as asaFtdApprovalSelection } from './ciscoAsaToCiscoFtd/reviewSelection'
import * as asaFgApi from './ciscoAsaToFortigate/migrationApi'
import * as asaPaApi from './ciscoAsaToPaloAlto/migrationApi'
import * as fgAsaApi from './fortigateToCiscoAsa/migrationApi'
import * as fgCpApi from './fortigateToCheckPoint/migrationApi'
import * as fgSrxApi from './fortigateToJuniperSrx/migrationApi'
import { expandSelection as expandFgSrxSelection, isReviewable as isFgSrxReviewable } from './fortigateToJuniperSrx/reviewSelection'
import * as paCpApi from './paloAltoToCheckPoint/migrationApi'
import { approvalSelection as paCpApprovalSelection } from './paloAltoToCheckPoint/reviewSelection'
import * as paAsaApi from './paloAltoToCiscoAsa/migrationApi'
import { approvalSelection as paAsaApprovalSelection } from './paloAltoToCiscoAsa/reviewSelection'
import * as paFtdApi from './paloAltoToCiscoFtd/migrationApi'
import { approvalSelection as paFtdApprovalSelection } from './paloAltoToCiscoFtd/reviewSelection'
import * as paFgApi from './paloAltoToFortigate/migrationApi'
import * as paSrxApi from './paloAltoToJuniperSrx/migrationApi'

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
  autoFilled?: boolean
  placeholder?: string
  choices?: string[]
  hint?: string
  groupKind: 'global' | 'mapping'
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
  total: number
}

export type UnifiedResultItem = {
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
  download: () => Promise<Blob>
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
  commandCount: number
  commandPreview: string
  downloads: UnifiedDownloadItem[]
}

export type UnifiedPairMeta = {
  id: string
  sourceVendor: 'fortigate' | 'palo_alto' | 'cisco_asa' | 'checkpoint'
  targetVendor: string
  targetLabel: string
  baseline: string
  format: string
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

const FAMILY_LABELS: Array<[string, string[]]> = [
  ['Interfaces & Zones', ['interface', 'zone', 'vlan', 'virtual_router', 'vsys', 'vdom', 'management_interface', 'loopback', 'aggregate']],
  ['Addresses & Groups', ['address', 'address_group', 'network_object', 'network_group']],
  ['Services & Groups', ['service', 'service_group']],
  ['Security Policies', ['security_rule', 'security_policy', 'policy', 'access_rule', 'acl']],
  ['NAT Rules', ['nat_rule', 'nat_policy', 'nat']],
  ['Routing', ['static_route', 'route', 'routing']],
  ['VPN & Schedules', ['ipsec', 'vpn', 'ike', 'schedule']],
]

function friendlyFamilyLabel(family: string): string {
  const normalized = family.toLowerCase()
  for (const [label, keys] of FAMILY_LABELS) {
    if (keys.some((key) => normalized === key || normalized.includes(key))) return label
  }
  return family.replaceAll('_', ' ')
}

type PlanItemLike = {
  item_key?: string
  family?: string
  source_object_type?: string
  source_kind?: string
  render_disposition?: string
  status?: string
  operation?: string | null
  source_name?: string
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
  reasons?: string[]
  warnings?: string[]
  export_category?: string
  reason?: string
}

function normalizeItemSettings(raw: unknown): Record<string, unknown> {
  if (!raw) return {}
  if (Array.isArray(raw)) {
    const out: Record<string, unknown> = {}
    for (const entry of raw) {
      if (!Array.isArray(entry) || entry.length < 2) continue
      const [key, vals] = entry
      if (typeof key !== 'string') continue
      if (Array.isArray(vals)) {
        out[key] = vals.length === 1 ? vals[0] : vals
      } else {
        out[key] = vals
      }
    }
    return out
  }
  if (typeof raw === 'object') {
    return raw as Record<string, unknown>
  }
  return {}
}

function itemFamilyKey(item: PlanItemLike): string {
  return item.family || item.source_object_type || item.source_kind || 'other'
}

function summarizePreparedScope(items: PlanItemLike[]): UnifiedScopeFamily[] {
  const byLabel = new Map<string, UnifiedScopeFamily>()
  for (const item of items) {
    const label = friendlyFamilyLabel(itemFamilyKey(item))
    let entry = byLabel.get(label)
    if (!entry) {
      entry = { family: label, label, ready: 0, needsMapping: 0, manual: 0, total: 0 }
      byLabel.set(label, entry)
    }
    entry.total += 1
    const disp = item.render_disposition ?? ''
    const status = item.status ?? ''
    const hasBlockers = (item.blockers?.length ?? 0) > 0 || (item.blocking_reasons?.length ?? 0) > 0
    if (disp) {
      if (['CREATE', 'CONFIGURE', 'REUSE'].includes(disp) && !hasBlockers) {
        entry.ready += 1
      } else if (['MANUAL', 'UNSUPPORTED', 'SKIP'].includes(disp)) {
        entry.manual += 1
      } else {
        entry.needsMapping += 1
      }
    } else if (status === 'READY') {
      entry.ready += 1
    } else if (status === 'UNSUPPORTED') {
      entry.manual += 1
    } else {
      entry.needsMapping += 1
    }
  }
  return [...byLabel.values()].sort((a, b) => b.total - a.total || a.label.localeCompare(b.label))
}

function summarizePlanItems(items: PlanItemLike[], configByItemKey?: Map<string, Record<string, unknown>>) {
  const convertedMap = new Map<string, number>()
  const excludedMap = new Map<string, { count: number; reason: string }>()
  const convertedItems: UnifiedResultItem[] = []
  const excludedItems: UnifiedResultItem[] = []
  let convertedTotal = 0
  let excludedCount = 0

  for (const item of items) {
    const disp = item.render_disposition ?? ''
    const status = item.status ?? ''
    const isIncluded = disp ? ['CREATE', 'CONFIGURE', 'REUSE'].includes(disp) : status === 'READY'
    const familyKey = itemFamilyKey(item)
    const label = friendlyFamilyLabel(familyKey)
    const scope = item.source_vdom || item.source_scope || undefined
    const targetScope = item.target_scope || item.target_vdom || item.target_vsys || undefined
    if (isIncluded) {
      convertedTotal += 1
      convertedMap.set(label, (convertedMap.get(label) ?? 0) + 1)
      const mergedAttributes: Record<string, unknown> = {
        ...normalizeItemSettings(item.item_key ? configByItemKey?.get(item.item_key) : undefined),
        ...normalizeItemSettings(item.configuration),
        ...normalizeItemSettings(item.settings),
      }
      if (targetScope && mergedAttributes.target_scope === undefined && mergedAttributes.target_vsys === undefined && mergedAttributes.target_vdom === undefined) {
        mergedAttributes.target_scope = targetScope
      }
      convertedItems.push({
        category: label,
        family: familyKey,
        sourceName: item.source_name || '—',
        targetName: item.target_name || item.source_name || '—',
        scope,
        disposition: disp || item.operation || 'CREATE',
        detail: targetScope ? `Scope: ${targetScope}` : '',
        attributes: Object.keys(mergedAttributes).length > 0 ? mergedAttributes : undefined,
        commands: Array.isArray(item.commands) ? item.commands : undefined,
      })
    } else {
      excludedCount += 1
      const reasonText =
        item.blockers?.[0]
        || item.blocking_reasons?.[0]
        || item.reasons?.[0]
        || item.warnings?.[0]
        || item.reason
        || (item.export_category ? item.export_category.toLowerCase().replaceAll('_', ' ') : '')
        || (disp === 'BLOCK' ? 'Unsupported or blocked dependency' : 'Requires manual configuration')
      const existing = excludedMap.get(label)
      if (existing) existing.count += 1
      else excludedMap.set(label, { count: 1, reason: reasonText })
      excludedItems.push({
        category: label,
        family: familyKey,
        sourceName: item.source_name || '—',
        targetName: item.target_name || '—',
        scope,
        disposition: disp || status || 'MANUAL',
        detail: reasonText,
      })
    }
  }

  return {
    convertedFamilies: [...convertedMap.entries()].map(([label, count]) => ({ family: label, label, count })),
    convertedItems,
    convertedTotal,
    excludedCount,
    excludedReasons: [...excludedMap.entries()].map(([label, info]) => ({ label, count: info.count, reason: info.reason })),
    excludedItems,
  }
}

function resolveSimpleStatus(planStatus: string | undefined, convertedTotal: number, excludedCount: number): UnifiedConversionResult['status'] {
  if (planStatus === 'READY_NO_CHANGES' || (convertedTotal === 0 && excludedCount === 0)) return 'NO_CHANGES'
  if (excludedCount > 0 || (planStatus && !['READY', 'READY_NO_CHANGES'].includes(planStatus))) return 'PARTIAL'
  return 'READY'
}

function statusLabelFor(status: UnifiedConversionResult['status']): string {
  if (status === 'NO_CHANGES') return 'No changes needed'
  if (status === 'PARTIAL') return 'Converted (partial — manual items excluded)'
  return 'Converted successfully'
}

function applyNestedOption(target: Record<string, unknown>, path: string, value: string) {
  const parts = path.split('.')
  let cursor: Record<string, unknown> = target
  for (let i = 0; i < parts.length - 1; i++) {
    const key = parts[i]
    const next = cursor[key]
    if (typeof next !== 'object' || next === null || Array.isArray(next)) {
      cursor[key] = {}
    }
    cursor = cursor[key] as Record<string, unknown>
  }
  const leaf = parts[parts.length - 1]
  if (leaf === 'security_level' || leaf === 'unit') {
    const num = Number(value)
    cursor[leaf] = Number.isFinite(num) ? num : value
  } else {
    cursor[leaf] = value
  }
}

function buildOptionsFromValues(base: Record<string, unknown>, values: Record<string, string>): Record<string, unknown> {
  const clone = JSON.parse(JSON.stringify(base)) as Record<string, unknown>
  for (const [key, value] of Object.entries(values)) {
    const trimmed = value.trim()
    if (!trimmed) continue
    applyNestedOption(clone, key, trimmed)
  }
  return clone
}

function extractPortNumber(text: string): number | null {
  const slashMatch = text.match(/\/(\d+)(?:\.\d+)?$/)
  if (slashMatch) return Number(slashMatch[1])
  const trailingMatch = text.match(/(\d+)$/)
  if (trailingMatch) return Number(trailingMatch[1])
  return null
}

function targetVendorForPair(pairId: string): string {
  return UNIFIED_PAIR_CATALOG.find((item) => item.id === pairId)?.targetVendor ?? ''
}

function suggestInterfaceName(targetVendor: string, sourceText: string, fallbackIndex: number, used: Set<string>): string {
  const portNum = extractPortNumber(sourceText)
  let candidateIndex = portNum !== null ? portNum : fallbackIndex + 1

  const formatForVendor = (idx: number): string => {
    if (targetVendor === 'palo_alto') return `ethernet1/${Math.max(1, idx)}`
    if (targetVendor === 'fortigate') return `port${Math.max(1, idx)}`
    if (targetVendor === 'juniper_srx') return `ge-0/0/${Math.max(0, portNum !== null && idx === portNum ? idx - 1 : idx - 1)}`
    if (targetVendor === 'cisco_asa') return `GigabitEthernet0/${Math.max(0, portNum !== null && idx === portNum ? idx - 1 : idx - 1)}`
    return `eth${Math.max(0, idx - 1)}`
  }

  let candidate = formatForVendor(candidateIndex)
  while (used.has(candidate)) {
    candidateIndex += 1
    candidate = formatForVendor(candidateIndex)
  }
  used.add(candidate)
  return candidate
}

const ROLE_COLUMN_ORDER: Array<{ role: UnifiedFieldRole; label: string }> = [
  { role: 'target_interface', label: 'Target Interface' },
  { role: 'unit', label: 'Unit' },
  { role: 'target_zone', label: 'Target Zone' },
  { role: 'nameif', label: 'Nameif' },
  { role: 'security_level', label: 'Security Level' },
  { role: 'value', label: 'Target Value' },
]

export function groupUnifiedFields(fields: UnifiedMatchField[]): {
  globalFields: UnifiedMatchField[]
  mappingColumns: UnifiedMappingColumn[]
  mappingRows: UnifiedMappingRow[]
} {
  const globalFields: UnifiedMatchField[] = []
  const rowMap = new Map<string, UnifiedMappingRow>()
  const presentRoles = new Set<UnifiedFieldRole>()

  for (const field of fields) {
    if (field.groupKind !== 'mapping') {
      globalFields.push(field)
      continue
    }
    const sourceName = field.sourceName || field.label.split('(')[0].trim() || field.key
    const rowId = `${field.scope ?? ''}::${sourceName}`
    let row = rowMap.get(rowId)
    if (!row) {
      row = { id: rowId, sourceName, scope: field.scope, fields: {} }
      rowMap.set(rowId, row)
    }
    const role: UnifiedFieldRole = field.fieldRole ?? 'value'
    if (row.fields[role]) {
      // Avoid overwriting an already-occupied slot in the same row by falling back to a separate row.
      const fallbackId = `${rowId}::${field.key}`
      rowMap.set(fallbackId, {
        id: fallbackId,
        sourceName,
        scope: field.scope,
        fields: { [role]: field },
      })
    } else {
      row.fields[role] = field
    }
    presentRoles.add(role)
  }

  const mappingColumns = ROLE_COLUMN_ORDER.filter((col) => presentRoles.has(col.role))
  return {
    globalFields,
    mappingColumns,
    mappingRows: [...rowMap.values()],
  }
}

function detectFieldRole(key: string, targetField?: string, label?: string): UnifiedFieldRole {
  const tf = (targetField ?? '').toLowerCase()
  const keyLower = key.toLowerCase()
  const labelLower = (label ?? '').toLowerCase()

  if (tf === 'unit' || keyLower.endsWith('.unit') || keyLower === 'unit') return 'unit'
  if (tf === 'security_level' || keyLower.endsWith('.security_level') || keyLower === 'security_level') {
    return 'security_level'
  }
  if (tf === 'nameif' || keyLower.endsWith('.nameif') || keyLower === 'nameif') return 'nameif'
  if (
    tf === 'target_zone'
    || tf === 'zone'
    || keyLower.endsWith(':target_zone')
    || keyLower.endsWith('.target_zone')
    || keyLower.endsWith('.zone')
    || keyLower.startsWith('zones.')
    || keyLower.startsWith('zone_mapping.')
    || keyLower.startsWith('interface_zones.')
    || keyLower.includes('target_zone')
    || labelLower.includes('zone')
  ) {
    return 'target_zone'
  }
  if (
    tf === 'target_interface'
    || tf === 'interface'
    || keyLower.endsWith(':target_interface')
    || keyLower.endsWith('.target_interface')
    || keyLower.endsWith('.interface')
    || keyLower.startsWith('interfaces.')
    || keyLower.startsWith('interface_mapping.')
    || keyLower.includes('target_interface')
    || labelLower.includes('interface')
  ) {
    return 'target_interface'
  }
  return 'value'
}

function isMappingField(key: string, sourceKind?: string | null): boolean {
  const kindLower = (sourceKind ?? '').toLowerCase()
  const keyLower = key.toLowerCase()
  if (kindLower === 'interface' || kindLower === 'zone' || kindLower === 'interfaces' || kindLower === 'zones') {
    return true
  }
  if (
    keyLower.startsWith('interfaces.')
    || keyLower.startsWith('interface_mapping.')
    || keyLower.startsWith('zones.')
    || keyLower.startsWith('zone_mapping.')
    || keyLower.startsWith('interface_zones.')
  ) {
    return true
  }
  return false
}

function sourceNameFromKey(key: string, role: UnifiedFieldRole): string | undefined {
  if (key.startsWith('interface_mapping.')) return key.slice('interface_mapping.'.length)
  if (key.startsWith('zone_mapping.')) return key.slice('zone_mapping.'.length)
  const parts = key.split('.')
  if (parts.length < 2) return undefined
  if (role === 'nameif' || role === 'security_level' || role === 'unit') {
    return parts.length >= 3 ? parts[parts.length - 2] : parts[1]
  }
  if (parts[0] === 'interfaces' || parts[0] === 'zones' || parts[0] === 'interface_zones') {
    return parts[parts.length - 1] === 'interface' || parts[parts.length - 1] === 'target_interface' || parts[parts.length - 1] === 'zone'
      ? parts[parts.length - 2]
      : parts.slice(1).join('.')
  }
  return undefined
}

function sanitizeZoneName(raw: string, fallbackIndex: number): string {
  const cleaned = raw
    .trim()
    .replace(/[^a-zA-Z0-9_-]/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 63)
  return cleaned || `zone_${fallbackIndex + 1}`
}

function suggestFieldDefault(
  pairId: string,
  field: UnifiedMatchField,
  index: number,
  usedInterfaces: Set<string>,
): string {
  if (field.choices?.length) return field.choices[0]
  const keyLower = field.key.toLowerCase()
  const labelLower = field.label.toLowerCase()
  const targetVendor = targetVendorForPair(pairId)
  const role = field.fieldRole ?? detectFieldRole(field.key, undefined, field.label)
  const baseSource = field.sourceName || field.label.split('(')[0].trim()

  if (role === 'unit') return '0'
  if (role === 'security_level') {
    if (/wan|outside|untrust|ext/i.test(`${baseSource} ${labelLower}`)) return '0'
    if (/lan|inside|trust|internal/i.test(`${baseSource} ${labelLower}`)) return '100'
    return '50'
  }
  if (role === 'nameif') {
    const clean = baseSource.replace(/[^a-zA-Z0-9_-]/g, '_').replace(/^_+|_+$/g, '').slice(0, 48)
    return clean || `if_${index + 1}`
  }
  if (role === 'target_zone') {
    return sanitizeZoneName(baseSource, index)
  }
  if (role === 'target_interface') {
    return suggestInterfaceName(targetVendor, baseSource || field.key, index, usedInterfaces)
  }
  if (keyLower.includes('virtual_router') || keyLower.endsWith('.router') || keyLower === 'router') {
    return 'default'
  }
  if (keyLower === 'vsys' || keyLower.endsWith(':vsys') || keyLower.includes('"vsys"') || labelLower.includes('(vsys)')) {
    return 'vsys1'
  }
  if (keyLower === 'vdom' || keyLower === 'source_vdom') return 'root'
  if (keyLower === 'routing_table') return 'inet.0'
  if (keyLower === 'timezone' || keyLower === 'target_timezone') return 'UTC'
  return ''
}

function applyVendorAutoFillDefaults(pairId: string, fields: UnifiedMatchField[]): UnifiedMatchField[] {
  const usedInterfaces = new Set<string>()
  for (const field of fields) {
    if (field.fieldRole === 'target_interface' && field.value.trim()) {
      usedInterfaces.add(field.value.trim())
    }
  }
  return fields.map((field, index) => {
    if (field.value.trim()) return field
    const suggested = suggestFieldDefault(pairId, field, index, usedInterfaces)
    if (!suggested) return field
    return { ...field, value: suggested, autoFilled: true }
  })
}

type GenericRequirementInput = {
  key: string
  label?: string
  source_vdom?: string | null
  source_kind?: string | null
  source_name?: string
  target_field?: string
  value?: unknown
  choices?: string[]
}

function extractGenericRequirements(
  reqs: GenericRequirementInput[] | undefined,
  existingValues: Record<string, string>,
): UnifiedMatchField[] {
  if (!Array.isArray(reqs)) return []
  return reqs
    .filter((req) => {
      const val = existingValues[req.key] ?? req.value
      return val === null || val === undefined || String(val).trim() === ''
    })
    .map((req) => {
      const label = req.label || req.source_name || req.key
      const role = detectFieldRole(req.key, req.target_field, label)
      const groupKind: 'global' | 'mapping' = isMappingField(req.key, req.source_kind) ? 'mapping' : 'global'
      const sourceName = req.source_name || (groupKind === 'mapping' ? sourceNameFromKey(req.key, role) : undefined)
      return {
        key: req.key,
        label,
        scope: req.source_vdom || undefined,
        value: existingValues[req.key] ?? '',
        choices: req.choices?.length ? req.choices : undefined,
        groupKind,
        sourceName,
        fieldRole: role,
      }
    })
}

function expandGenericDispositionSelection(
  items: Array<{ key: string; dependencies: string[]; render_disposition: string; blockers?: string[]; approval_group?: string | null }>,
): string[] {
  const byKey = new Map(items.map((item) => [item.key, item]))
  const groups = new Map<string, string[]>()
  for (const item of items) {
    if (item.approval_group) groups.set(item.approval_group, [...(groups.get(item.approval_group) ?? []), item.key])
  }
  const eligible = new Set<string>()
  const visiting = new Set<string>()
  const add = (key: string): boolean => {
    if (eligible.has(key)) return true
    if (visiting.has(key)) return false
    const item = byKey.get(key)
    if (!item || !['CREATE', 'CONFIGURE', 'REUSE'].includes(item.render_disposition) || (item.blockers?.length ?? 0) > 0) return false
    visiting.add(key)
    const depsOk = item.dependencies.every(add)
    visiting.delete(key)
    if (!depsOk) return false
    eligible.add(key)
    if (item.approval_group) {
      for (const sibling of groups.get(item.approval_group) ?? []) add(sibling)
    }
    return true
  }
  for (const item of items) add(item.key)
  return items.filter((item) => eligible.has(item.key)).map((item) => item.key)
}

function buildAsaPairOptions(pairId: string, matchValues: Record<string, string>): Record<string, unknown> {
  const interfaceMapping: Record<string, string> = {}
  const zoneMapping: Record<string, string> = {}
  for (const [key, value] of Object.entries(matchValues)) {
    const trimmed = value.trim()
    if (!trimmed) continue
    if (key.startsWith('interface_mapping.')) {
      interfaceMapping[key.slice('interface_mapping.'.length)] = trimmed
    } else if (key.startsWith('zone_mapping.')) {
      zoneMapping[key.slice('zone_mapping.'.length)] = trimmed
    }
  }
  const sourceContext = matchValues.source_context?.trim()
  const base: Record<string, unknown> = pairId === 'cisco_asa_to_palo_alto'
    ? {
        target_vsys: matchValues.target_vsys?.trim() || 'vsys1',
        virtual_router: matchValues.virtual_router?.trim() || 'default',
        interface_mapping: interfaceMapping,
        zone_mapping: zoneMapping,
        allow_default_route_egress: true,
      }
    : {
        target_vdom: matchValues.target_vdom?.trim() || 'root',
        interface_mapping: interfaceMapping,
        zone_mapping: zoneMapping,
        allow_default_route_egress: true,
      }
  if (sourceContext) {
    base.source_context = sourceContext
  }
  return base
}

function normalizeAsaPlanItems(items: asaFgApi.AsaMigrationPlanItem[]): PlanItemLike[] {
  const blockedValidation = new Set(['BLOCKED', 'CONFLICT', 'DEPENDENCY_BLOCKED', 'SEMANTIC_BLOCKED'])
  return items.map((item) => {
    const planningStatus = (item.planning_status ?? '').toUpperCase()
    const targetAction = (item.target_action ?? '').toUpperCase()
    const validationStatus = (item.validation_status ?? '').toUpperCase()
    let renderDisposition = 'MANUAL'
    if (planningStatus === 'SUPPORTED') {
      if (blockedValidation.has(validationStatus)) {
        renderDisposition = 'BLOCK'
      } else if (targetAction === 'NONE') {
        renderDisposition = 'MANUAL'
      } else {
        renderDisposition = targetAction || 'CREATE'
      }
    }
    const isBlocked = planningStatus !== 'SUPPORTED' || blockedValidation.has(validationStatus)
    const blockers = isBlocked
      ? (item.reasons?.length ? item.reasons : item.decision_codes)
      : []
    return {
      item_key: item.item_id,
      family: item.family,
      render_disposition: renderDisposition,
      source_name: item.source_references?.join(', ') || item.target_name || item.item_id,
      target_name: item.target_name ?? null,
      source_scope: item.source_context ?? null,
      target_vdom: item.target_vdom ?? null,
      target_vsys: item.target_vsys ?? null,
      settings: (item.settings ?? item.canonical_fields) as Record<string, unknown> | undefined,
      blockers,
      reasons: item.reasons,
    }
  })
}

function extractAsaMatchFields(
  pairId: string,
  review: asaFgApi.AsaMigrationReview,
  matchValues: Record<string, string>,
): UnifiedMatchField[] {
  const fields: UnifiedMatchField[] = []
  const allDecisions = [
    ...(review.decisions?.decisions ?? []),
    ...(review.plan?.decisions ?? []),
  ]
  const availableContexts = review.plan?.scope?.available_contexts ?? []
  const needsContext = availableContexts.length > 0 && (
    allDecisions.some((d) => d.code === 'SOURCE_CONTEXT_REQUIRED')
    || (review.plan?.scope?.mode === 'multiple' && !review.plan?.scope?.selected_context)
  )
  if (needsContext && !matchValues.source_context?.trim()) {
    fields.push({
      key: 'source_context',
      label: 'ASA Security Context',
      value: matchValues.source_context ?? '',
      choices: availableContexts,
      groupKind: 'global',
      fieldRole: 'value',
    })
  }

  const seenIfaces = new Set<string>()
  for (const dec of allDecisions) {
    if (dec.code !== 'MISSING_INTERFACE_MAPPING') continue
    const ref = (dec.source_reference || '').trim()
    if (!ref || seenIfaces.has(ref)) continue
    seenIfaces.add(ref)
    const ifKey = `interface_mapping.${ref}`
    if (!matchValues[ifKey]?.trim()) {
      fields.push({
        key: ifKey,
        label: ref,
        scope: dec.source_context ?? undefined,
        value: matchValues[ifKey] ?? '',
        placeholder: pairId === 'cisco_asa_to_palo_alto' ? 'e.g. ethernet1/1' : 'e.g. port1',
        groupKind: 'mapping',
        sourceName: ref,
        fieldRole: 'target_interface',
      })
    }
    if (pairId === 'cisco_asa_to_palo_alto') {
      const zoneKey = `zone_mapping.${ref}`
      if (!matchValues[zoneKey]?.trim()) {
        fields.push({
          key: zoneKey,
          label: ref,
          scope: dec.source_context ?? undefined,
          value: matchValues[zoneKey] ?? '',
          placeholder: 'e.g. trust',
          groupKind: 'mapping',
          sourceName: ref,
          fieldRole: 'target_zone',
        })
      }
    }
  }
  return fields
}

const PA_FG_DEFAULT_OPTIONS = {
  source_scope: '',
  vdom: 'root',
  interfaces: {},
  zones: {},
  routers: {},
  profile: {},
  timezone: '',
  policy_settings: {},
}

/** Prepare a migration pair and return only the minimal fields that need user matching (with vendor defaults pre-filled). */
export async function prepareUnifiedMigration(
  pairId: string,
  source: SourceEvidence,
  matchValues: Record<string, string> = {},
): Promise<UnifiedPreparedState> {
  const state = await prepareUnifiedMigrationRaw(pairId, source, matchValues)
  return { ...state, fields: applyVendorAutoFillDefaults(pairId, state.fields) }
}

async function prepareUnifiedMigrationRaw(
  pairId: string,
  source: SourceEvidence,
  matchValues: Record<string, string> = {},
): Promise<UnifiedPreparedState> {
  const meta = UNIFIED_PAIR_CATALOG.find((item) => item.id === pairId)
  if (!meta) throw new Error(`Unsupported migration pair: ${pairId}`)

  if (pairId === 'fortigate_to_palo_alto') {
    const overrides = Object.fromEntries(Object.entries(matchValues).filter(([, v]) => v.trim()).map(([k, v]) => [k, v.trim()]))
    const result = await postJson<ReviewData & { draft: MigrationDraft }>('/api/migration/design/prepare', {
      source,
      workflow_mode: 'OFFLINE_EXPORT',
      ...(Object.keys(overrides).length ? { draft_overrides: overrides } : {}),
    })
    const draftByDecisionKey = new Map(
      result.draft.decisions
        .filter((row) => row.decision_key)
        .map((row) => [row.decision_key!, row]),
    )
    const fields: UnifiedMatchField[] = result.decisions.decisions
      .filter((row) => {
        if (row.mode === 'AUTO' || row.mode === 'UNSUPPORTED' || row.review_state === 'CONFIRMED') return false
        if (row.value || row.suggested_value) return false
        return draftByDecisionKey.get(row.key)?.status !== 'UNSUPPORTED'
      })
      .map((row) => {
        const draftRow = draftByDecisionKey.get(row.key)
        const role = detectFieldRole(row.key, row.target_field, row.source_name)
        const groupKind: 'global' | 'mapping' = isMappingField(row.key, row.source_kind) ? 'mapping' : 'global'
        const value = matchValues[row.key] ?? draftRow?.proposed_value ?? ''
        return {
          key: row.key,
          label: `${row.source_name} (${(row.target_field || 'target').replaceAll('_', ' ')})`,
          scope: row.source_vdom || undefined,
          value,
          autoFilled: Boolean(!matchValues[row.key] && draftRow?.proposed_value),
          placeholder: role === 'target_interface' ? 'e.g. ethernet1/1' : 'Enter target value',
          groupKind,
          sourceName: row.source_name,
          fieldRole: role,
        }
      })
    const readyCount = result.draft.configuration.filter((row) => row.status === 'READY').length
    const manualCount = result.draft.configuration.filter((row) => row.status === 'UNSUPPORTED').length
    const blockedCount = result.draft.configuration.length - readyCount - manualCount
    return {
      pairId,
      targetLabel: meta.targetLabel,
      fields,
      scopeFamilies: summarizePreparedScope(result.draft.configuration),
      readyCount,
      blockedCount,
      manualCount,
      totalCount: result.draft.configuration.length,
      raw: result,
    }
  }

  if (pairId === 'palo_alto_to_fortigate') {
    const baseOptions = buildOptionsFromValues(PA_FG_DEFAULT_OPTIONS, matchValues)
    const result = await paFgApi.prepare(source, baseOptions)
    const fields: UnifiedMatchField[] = (result.requirements.decisions ?? [])
      .filter((req) => req.mode !== 'AUTO' && (req.value === null || req.value === undefined || String(req.value).trim() === '') && !matchValues[req.key]?.trim())
      .map((req) => {
        const role = detectFieldRole(req.key, req.field, req.label)
        const groupKind: 'global' | 'mapping' = isMappingField(req.key) ? 'mapping' : 'global'
        return {
          key: req.key,
          label: req.label,
          value: matchValues[req.key] ?? '',
          choices: req.choices?.length ? req.choices : undefined,
          groupKind,
          sourceName: groupKind === 'mapping' ? sourceNameFromKey(req.key, role) : undefined,
          fieldRole: role,
        }
      })
    const items = result.draft.configuration ?? []
    const readyCount = items.filter((r) => ['CREATE', 'REUSE'].includes(r.render_disposition) && !r.blocking_reasons.length).length
    const manualCount = items.filter((r) => ['MANUAL', 'UNSUPPORTED', 'SKIP'].includes(r.render_disposition)).length
    const blockedCount = items.length - readyCount - manualCount
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'fortigate_to_cisco_asa') {
    const baseOptions = buildOptionsFromValues(
      { source_vdom: '', target_context: '', target_version: '', target_mode: '', interfaces: {}, source_timezone: '', target_timezone: '', nat_evidence: {} },
      matchValues,
    )
    const result = await fgAsaApi.prepare(source, baseOptions as Parameters<typeof fgAsaApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'fortigate_to_juniper_srx') {
    const baseOptions = buildOptionsFromValues(
      { source_vdom: '', target_context: '', target_version: '', target_mode: '', routing_table: '', timezone: '', interfaces: {}, zones: {} },
      matchValues,
    )
    const result = await fgSrxApi.prepare(source, baseOptions as Parameters<typeof fgSrxApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => isFgSrxReviewable(i)).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'fortigate_to_checkpoint') {
    const baseOptions = buildOptionsFromValues(
      { target_mode: 'new', source_vdom: '', management_target: '', management_domain: '', management_api_version: '1.8.1', gaia_target: '', policy_package: '', access_layer: '', install_on: [], insertion_anchor: '', insertion_relation: '', target_cleanup_action: '' },
      matchValues,
    )
    const result = await fgCpApi.prepare(source, baseOptions as Parameters<typeof fgCpApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition)).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'palo_alto_to_juniper_srx') {
    const baseOptions = buildOptionsFromValues(
      { source_scope: null, target_context: 'standalone', target_version: '25.2R1', target_mode: 'standalone', interfaces: {}, zones: {}, interface_zones: {}, routing_table: 'inet.0', vlan_interfaces_available: true },
      matchValues,
    )
    const result = await paSrxApi.prepare(source, baseOptions as Parameters<typeof paSrxApi.prepare>[1])
    const fields = extractGenericRequirements(
      (result.requirements?.decisions ?? []).map((d) => ({
        key: d.key,
        label: `${d.source_name} (${d.family})`,
        source_kind: d.family,
        source_name: d.source_name,
        value: d.mode === 'AUTO' ? 'AUTO' : d.value,
      })),
      matchValues,
    )
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = result.report.coverage?.manual_records ?? items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: Math.max(0, items.length - readyCount - manualCount), manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'palo_alto_to_cisco_asa') {
    const baseOptions = buildOptionsFromValues(
      { source_scope: null, target_context: 'single', target_version: '9.20', target_mode: 'routed', interfaces: {}, new_target_confirmed: false, routing_complete: false, permit_inter_interface: false, permit_intra_interface: false, ace_limit: 256 },
      matchValues,
    )
    const result = await paAsaApi.prepare(source, baseOptions as Parameters<typeof paAsaApi.prepare>[1])
    const fields = extractGenericRequirements(
      (result.requirements?.decisions ?? []).map((d) => ({
        key: d.key,
        label: `${d.source_name} (${d.family})`,
        source_kind: d.family,
        source_name: d.source_name,
        value: d.mode === 'AUTO' ? 'AUTO' : d.value,
      })),
      matchValues,
    )
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'palo_alto_to_checkpoint') {
    const baseOptions = buildOptionsFromValues(
      { source_scope: '', target_mode: 'new', management_target: '', management_domain: '', management_api_version: '1.8.1', gaia_target: '', policy_package: '', access_layer: '', install_on: [], insertion_anchor: '', insertion_relation: '', target_cleanup_action: '' },
      matchValues,
    )
    const result = await paCpApi.prepare(source, baseOptions as Parameters<typeof paCpApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'cisco_asa_to_fortigate' || pairId === 'cisco_asa_to_palo_alto') {
    const api = pairId === 'cisco_asa_to_fortigate' ? asaFgApi : asaPaApi
    const options = buildAsaPairOptions(pairId, matchValues)
    const result = await api.review(source, options)
    const fields = extractAsaMatchFields(pairId, result, matchValues)
    const items = normalizeAsaPlanItems(result.plan?.items ?? [])
    const readyCount = items.filter((i) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(i.render_disposition ?? '') && !(i.blockers?.length ?? 0)).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED', 'SKIP'].includes(i.render_disposition ?? '')).length
    return {
      pairId,
      targetLabel: meta.targetLabel,
      fields,
      scopeFamilies: summarizePreparedScope(items),
      readyCount,
      blockedCount: items.length - readyCount - manualCount,
      manualCount,
      totalCount: items.length,
      raw: result,
    }
  }

  if (pairId === 'cisco_asa_to_cisco_ftd') {
    const baseOptions = buildOptionsFromValues(
      {
        source_context: '',
        target_mode: 'new',
        manager_target: '',
        domain_id: '',
        domain_name: '',
        fmc_api_version: '7.7.0',
        policy_name: '',
        nat_policy_name: '',
        target_device_id: '',
        target_device_name: '',
      },
      matchValues,
    )
    const result = await asaFtdApi.prepare(source, baseOptions as Parameters<typeof asaFtdApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return {
      pairId,
      targetLabel: meta.targetLabel,
      fields,
      scopeFamilies: summarizePreparedScope(items),
      readyCount,
      blockedCount: items.length - readyCount - manualCount,
      manualCount,
      totalCount: items.length,
      raw: result,
    }
  }

  if (pairId === 'checkpoint_to_palo_alto') {
    const baseOptions = buildOptionsFromValues(
      { source_domain: '', policy_package: '', access_layer: '', source_gateway: '', gaia_gateway: '', target_vsys: 'vsys1', virtual_router: 'default', target_version: '11.1', interface_mapping: {}, zone_mapping: {} },
      matchValues,
    )
    const result = await cpPaApi.prepare(source, baseOptions as Parameters<typeof cpPaApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  if (pairId === 'checkpoint_to_fortigate') {
    const baseOptions = buildOptionsFromValues(
      { source_domain: '', policy_package: '', access_layer: '', source_gateway: '', gaia_gateway: '', target_vdom: 'root', target_version: '7.4.6', interface_mapping: {}, zone_mapping: {} },
      matchValues,
    )
    const result = await cpFgApi.prepare(source, baseOptions as Parameters<typeof cpFgApi.prepare>[1])
    const fields = extractGenericRequirements(result.requirements, matchValues)
    const items = result.report.items ?? []
    const readyCount = items.filter((i) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
    const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
    return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
  }

  // palo_alto_to_cisco_ftd
  const baseOptions = buildOptionsFromValues(
    { source_scope: '', target_mode: 'new', manager_target: '', domain_id: '', domain_name: '', fmc_api_version: '7.7.0', policy_name: '', target_device_id: '', target_device_name: '' },
    matchValues,
  )
  const result = await paFtdApi.prepare(source, baseOptions as Parameters<typeof paFtdApi.prepare>[1])
  const fields = extractGenericRequirements(result.requirements, matchValues)
  const items = result.report.items ?? []
  const readyCount = items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).length
  const manualCount = items.filter((i) => ['MANUAL', 'UNSUPPORTED'].includes(i.render_disposition)).length
  return { pairId, targetLabel: meta.targetLabel, fields, scopeFamilies: summarizePreparedScope(items), readyCount, blockedCount: items.length - readyCount - manualCount, manualCount, totalCount: items.length, raw: result }
}

/** Auto-approve eligible items and build the final conversion artifact for any pair. */
export async function executeUnifiedConversion(
  pairId: string,
  source: SourceEvidence,
  prepared: UnifiedPreparedState,
  matchValues: Record<string, string>,
): Promise<UnifiedConversionResult> {
  const meta = UNIFIED_PAIR_CATALOG.find((item) => item.id === pairId)!

  if (pairId === 'fortigate_to_palo_alto') {
    const review = prepared.raw as ReviewData & { draft: MigrationDraft }
    const rows: DraftRow[] = [...review.draft.decisions, ...review.draft.configuration]
    const selectedGroups = draftDependencies(
      rows,
      [...readyConfigurationKeys(rows, []), ...readyDecisionKeys(rows, [])],
      [],
    )
    const approved = await postJson<{ decision_document: DecisionDocument }>('/api/migration/design/approve', {
      source,
      workflow_mode: review.draft.context.workflow_mode ?? 'OFFLINE_EXPORT',
      ...(review.draft.context.reference_role ? { reference_role: review.draft.context.reference_role } : {}),
      decision_document: { ...(review.decision_document ?? {}), decisions: review.decisions.decisions },
      draft: review.draft,
      draft_digest: review.draft.digest,
      draft_overrides: review.draft.context.overrides,
      selected_groups: selectedGroups,
      service_name_overrides: review.draft.context.service_names ?? {},
      conversion_settings: review.draft.context.conversion_settings ?? {},
    })
    const artifact = await buildPlan(source, approved.decision_document, null, undefined, 'offline')
    const configByItemKey = new Map<string, Record<string, unknown>>()
    for (const row of review.draft.configuration) {
      if (row.item_key && row.configuration) {
        configByItemKey.set(row.item_key, row.configuration)
      }
    }
    const summary = summarizePlanItems((artifact.report.items ?? []) as Parameters<typeof summarizePlanItems>[0], configByItemKey)
    const status = resolveSimpleStatus(artifact.plan_status, summary.convertedTotal, summary.excludedCount)
    const partialSuffix = status === 'PARTIAL' ? '_PARTIAL' : ''
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.artifact.command_count,
      commandPreview: artifact.artifact.commands.join('\n'),
      downloads: [
        { id: 'commands', label: 'Download .set', filename: `palo_alto_config${partialSuffix}.set`, primary: true, download: () => downloadCommands(artifact) },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: `migration_fortigate_to_palo_alto${partialSuffix}.zip`, download: () => downloadBundle(artifact, source) },
      ],
    }
  }

  if (pairId === 'palo_alto_to_fortigate') {
    const review = prepared.raw as Awaited<ReturnType<typeof paFgApi.prepare>>
    const options = buildOptionsFromValues(PA_FG_DEFAULT_OPTIONS, matchValues) as Parameters<typeof paFgApi.approve>[1]
    const eligibleKeys = review.draft.configuration
      .filter((r) => ['CREATE', 'REUSE'].includes(r.render_disposition) && !r.blocking_reasons.length)
      .map((r) => r.key)
    if (eligibleKeys.length === 0) {
      const summary = summarizePlanItems(review.draft.configuration ?? [])
      const status = resolveSimpleStatus('NO_CHANGES', summary.convertedTotal, summary.excludedCount)
      return {
        pairId,
        targetLabel: meta.targetLabel,
        status,
        statusLabel: statusLabelFor(status),
        ...summary,
        commandCount: 0,
        commandPreview: '',
        downloads: [],
      }
    }
    const eligible = paFgApi.approvalSelection(review.draft.configuration, eligibleKeys)
    const { approval } = await paFgApi.approve(source, options, null, review.draft, eligible)
    const { artifact } = await paFgApi.build(source, options, null, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.commands.join('\n'),
      downloads: [
        { id: 'commands', label: 'Download .conf', filename: 'fortigate_config.conf', primary: true, download: () => paFgApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_fortigate.zip', download: () => paFgApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'fortigate_to_cisco_asa') {
    const review = prepared.raw as Awaited<ReturnType<typeof fgAsaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof fgAsaApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [])
    const { approval } = await fgAsaApi.approve(source, options, review.draft, eligible)
    const { artifact } = await fgAsaApi.build(source, options, approval)
    const preview = await fgAsaApi.commandPreview(artifact)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: preview.text,
      downloads: [
        { id: 'commands', label: 'Download .cfg', filename: 'asa_config.cfg', primary: true, download: () => fgAsaApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_cisco_asa.zip', download: () => fgAsaApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'fortigate_to_juniper_srx') {
    const review = prepared.raw as Awaited<ReturnType<typeof fgSrxApi.prepare>>
    const options = buildOptionsFromValues((review.options ?? {}) as unknown as Record<string, unknown>, matchValues) as Parameters<typeof fgSrxApi.approve>[1]
    const eligible = expandFgSrxSelection(review.report.items ?? [], (review.report.items ?? []).filter(isFgSrxReviewable).map((i) => i.key))
    const { approval } = await fgSrxApi.approve(source, options, review.draft, eligible)
    const { artifact } = await fgSrxApi.build(source, options, approval)
    const preview = await fgSrxApi.commandPreview(artifact)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: preview.text,
      downloads: [
        { id: 'commands', label: 'Download .set', filename: 'srx_config.set', primary: true, download: () => fgSrxApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_juniper_srx.zip', download: () => fgSrxApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'fortigate_to_checkpoint') {
    const review = prepared.raw as Awaited<ReturnType<typeof fgCpApi.prepare>>
    const options = buildOptionsFromValues((review.options ?? {}) as unknown as Record<string, unknown>, matchValues) as Parameters<typeof fgCpApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [])
    const { approval } = await fgCpApi.approve(source, options, review.draft, eligible)
    const { artifact } = await fgCpApi.build(source, options, approval)
    const preview = await fgCpApi.preview(source, artifact)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    const previewText = Object.entries(preview.files).map(([name, file]) => `# === ${name} ===\n${file.text}`).join('\n\n')
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: Object.keys(preview.files).length,
      commandPreview: previewText,
      downloads: [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_fortigate_to_checkpoint.zip', primary: true, download: () => fgCpApi.download(source, artifact, 'bundle') },
        { id: 'gaia', label: 'Download Gaia (.clish)', filename: 'gaia_config.clish', download: () => fgCpApi.download(source, artifact, 'gaia-config') },
        { id: 'mgmt', label: 'Download Management (.sh)', filename: 'checkpoint_management.sh', download: () => fgCpApi.download(source, artifact, 'management-commands') },
      ],
    }
  }

  if (pairId === 'palo_alto_to_juniper_srx') {
    const review = prepared.raw as Awaited<ReturnType<typeof paSrxApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paSrxApi.approve>[1]
    const eligible = expandGenericDispositionSelection(review.report.items ?? [])
    const { approval } = await paSrxApi.approve(source, options, review.draft, eligible)
    const { artifact } = await paSrxApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.command_text,
      downloads: [
        { id: 'commands', label: 'Download .set', filename: 'srx_config.set', primary: true, download: () => paSrxApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_juniper_srx.zip', download: () => paSrxApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'palo_alto_to_cisco_asa') {
    const review = prepared.raw as Awaited<ReturnType<typeof paAsaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paAsaApi.approve>[1]
    const eligible = paAsaApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await paAsaApi.approve(source, options, review.draft, eligible)
    const { artifact } = await paAsaApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.command_text,
      downloads: [
        { id: 'commands', label: 'Download .cfg', filename: 'asa_config.cfg', primary: true, download: () => paAsaApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_cisco_asa.zip', download: () => paAsaApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'palo_alto_to_checkpoint') {
    const review = prepared.raw as Awaited<ReturnType<typeof paCpApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paCpApi.approve>[1]
    const eligible = paCpApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await paCpApi.approve(source, options, review.draft, eligible)
    const { artifact } = await paCpApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    const previewText = Object.entries(artifact.files ?? {}).map(([name, file]) => `# === ${name} ===\n${file.content}`).join('\n\n')
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: Object.keys(artifact.files ?? {}).length,
      commandPreview: previewText,
      downloads: [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_checkpoint.zip', primary: true, download: () => paCpApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'cisco_asa_to_fortigate' || pairId === 'cisco_asa_to_palo_alto') {
    const isFg = pairId === 'cisco_asa_to_fortigate'
    const api = isFg ? asaFgApi : asaPaApi
    const options = buildAsaPairOptions(pairId, matchValues)
    const review = await api.review(source, options)
    const items = normalizeAsaPlanItems(review.plan?.items ?? [])
    const summary = summarizePlanItems(items)
    const planStatus = review.deployment_ready ? 'READY' : (summary.convertedTotal > 0 ? 'PARTIAL' : 'BLOCKED')
    const status = resolveSimpleStatus(planStatus, summary.convertedTotal, summary.excludedCount)
    const commands = review.deployable_commands?.length ? review.deployable_commands : (review.candidate_commands ?? [])
    const ext = isFg ? 'conf' : 'set'
    const primaryFilename = review.deployment_ready ? `deployable_config.${ext}` : `candidate_config.${ext}`
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: commands.length,
      commandPreview: commands.join('\n'),
      downloads: [
        { id: 'commands', label: `Download .${ext}`, filename: primaryFilename, primary: true, download: () => api.download(source, options, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: `migration_${pairId}.zip`, download: () => api.download(source, options, 'bundle') },
      ],
    }
  }

  if (pairId === 'cisco_asa_to_cisco_ftd') {
    const review = prepared.raw as Awaited<ReturnType<typeof asaFtdApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof asaFtdApi.approve>[1]
    const eligible = asaFtdApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await asaFtdApi.approve(source, options, review.draft, eligible)
    const { artifact } = await asaFtdApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    const previewText = Object.entries(artifact.files ?? {}).map(([name, file]) => `# === ${name} ===\n${file.content}`).join('\n\n')
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: Object.keys(artifact.files ?? {}).length,
      commandPreview: previewText,
      downloads: [
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_cisco_asa_to_cisco_ftd.zip', primary: true, download: () => asaFtdApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'checkpoint_to_palo_alto') {
    const review = prepared.raw as Awaited<ReturnType<typeof cpPaApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof cpPaApi.approve>[1]
    const eligible = cpPaApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await cpPaApi.approve(source, options, review.draft, eligible)
    const { artifact } = await cpPaApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.command_text,
      downloads: [
        { id: 'commands', label: 'Download .set', filename: 'palo_alto_config.set', primary: true, download: () => cpPaApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_checkpoint_to_palo_alto.zip', download: () => cpPaApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  if (pairId === 'checkpoint_to_fortigate') {
    const review = prepared.raw as Awaited<ReturnType<typeof cpFgApi.prepare>>
    const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof cpFgApi.approve>[1]
    const eligible = cpFgApprovalSelection(
      review.report.items,
      review.report.items.filter((i) => ['CREATE', 'CONFIGURE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
    )
    const { approval } = await cpFgApi.approve(source, options, review.draft, eligible)
    const { artifact } = await cpFgApi.build(source, options, approval)
    const summary = summarizePlanItems(artifact.report.items ?? [])
    const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
    return {
      pairId,
      targetLabel: meta.targetLabel,
      status,
      statusLabel: statusLabelFor(status),
      ...summary,
      commandCount: artifact.command_count,
      commandPreview: artifact.command_text,
      downloads: [
        { id: 'commands', label: 'Download .conf', filename: 'fortigate_config.conf', primary: true, download: () => cpFgApi.download(source, artifact, 'commands') },
        { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_checkpoint_to_fortigate.zip', download: () => cpFgApi.download(source, artifact, 'bundle') },
      ],
    }
  }

  // palo_alto_to_cisco_ftd
  const review = prepared.raw as Awaited<ReturnType<typeof paFtdApi.prepare>>
  const options = buildOptionsFromValues(review.options as unknown as Record<string, unknown>, matchValues) as Parameters<typeof paFtdApi.approve>[1]
  const eligible = paFtdApprovalSelection(
    review.report.items,
    review.report.items.filter((i) => ['CREATE', 'REUSE'].includes(i.render_disposition) && !i.blockers.length).map((i) => i.key),
  )
  const { approval } = await paFtdApi.approve(source, options, review.draft, eligible)
  const { artifact } = await paFtdApi.build(source, options, approval)
  const summary = summarizePlanItems(artifact.report.items ?? [])
  const status = resolveSimpleStatus(artifact.report.plan_status, summary.convertedTotal, summary.excludedCount)
  const previewText = Object.entries(artifact.files ?? {}).map(([name, file]) => `# === ${name} ===\n${file.content}`).join('\n\n')
  return {
    pairId,
    targetLabel: meta.targetLabel,
    status,
    statusLabel: statusLabelFor(status),
    ...summary,
    commandCount: Object.keys(artifact.files ?? {}).length,
    commandPreview: previewText,
    downloads: [
      { id: 'bundle', label: 'Download bundle (.zip)', filename: 'migration_palo_alto_to_cisco_ftd.zip', primary: true, download: () => paFtdApi.download(source, artifact, 'bundle') },
    ],
  }
}
