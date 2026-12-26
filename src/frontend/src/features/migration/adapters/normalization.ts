import {
  FAMILY_LABELS,
  type GenericRequirementInput,
  type PlanItemLike,
  type ReviewClassification,
  type UnifiedConversionResult,
  type UnifiedFieldRole,
  type UnifiedMappingColumn,
  type UnifiedMappingRow,
  type UnifiedMatchField,
  type UnifiedResultItem,
  type UnifiedScopeFamily,
} from './contracts'

export function friendlyFamilyLabel(family: string): string {
  const normalized = family.toLowerCase().replaceAll('-', '_')
  for (const [label, keys] of FAMILY_LABELS) if (keys.includes(normalized) || label.toLowerCase() === normalized) return label
  // Prefer specific semantics to generic substrings such as policy, service or VPN.
  if (/host_check|endpoint|authentication|user_group|users\/admin|admin_profile/.test(normalized)) return 'Authentication'
  if (/waf|ips_|antivirus|webfilter|dnsfilter|protocol_options|session_helper|security_profile|profile_group|ssl_ssh|dlp_|file_filter/.test(normalized)) return 'Security Profiles'
  if (/vip|ip_pool|(?:^|_)nat(?:_|$)/.test(normalized)) return 'NAT'
  if (/route|routing|sdwan|sd_wan/.test(normalized)) return 'Routing'
  if (/schedule/.test(normalized)) return 'Schedules'
  if (/ipsec|vpn|ike/.test(normalized)) return 'VPN'
  if (/wildcard_fqdn|address|network_object|network_group/.test(normalized)) return 'Objects'
  if (/service|application/.test(normalized)) return 'Services'
  if (/interface|zone|vlan|vsys|vdom|aggregate/.test(normalized)) return 'Interfaces & Zones'
  if (/policy|rule|acl/.test(normalized)) return 'Policies'
  if (/user|admin|identity|auth|ldap|radius/.test(normalized)) return 'Authentication'
  return 'System'
}

export function reviewClassification(item: UnifiedResultItem): ReviewClassification {
  if (item.reviewClassification) return item.reviewClassification
  if (['CREATE', 'CONFIGURE', 'REUSE', 'READY'].includes(item.disposition)) return 'Ready'
  if (['NEEDS_INPUT', 'CONFLICT', 'NEEDS_MAPPING', 'PENDING'].includes(item.disposition)) return 'Needs input'
  return 'Manual'
}

function classifyPlanItem(item: PlanItemLike, included: boolean): ReviewClassification {
  if (included) return 'Ready'
  if (item.review_classification === 'REFERENCE_ONLY' || item.export_category === 'DISABLED_SOURCE') return 'Reference only'
  const state = item.render_disposition || item.status || ''
  if (['NEEDS_INPUT', 'NEEDS_MAPPING', 'CONFLICT', 'PENDING'].includes(state) || item.readiness === 'PENDING') return 'Needs input'
  return 'Manual'
}

/** Project coverage-only records without changing raw approval keys, dispositions or signed artifacts. */
type CoverageReview = { unplanned?: PlanItemLike[]; records?: PlanItemLike[]; manual_records?: number }

export function coverageReviewRows(coverage: CoverageReview | undefined): PlanItemLike[] {
  const gaps = coverage?.unplanned ?? (coverage?.records ?? []).filter(row => !row.plan_item_keys?.length)
  return gaps.filter(row => !row.scope_excluded).map(row => ({
    ...row,
    family: row.review_group?.family || row.family || row.source_kind || (row.source_path?.startsWith('waf profile') ? 'waf_profile' :
      row.source_path?.startsWith('vpn ssl') ? 'ssl_vpn' : row.source_path?.startsWith('firewall wildcard-fqdn') ? 'wildcard_fqdn' :
      row.source_path === 'firewall service category' ? 'service_category' : 'source_section'),
    render_disposition: 'BLOCK',
    status: row.status,
    source_name: row.source_name || row.source_path || 'Source record',
    reason: row.review_reason || row.reason || ('Preserved source section: ' + (row.source_path || 'unplanned configuration') + '; no executable planner coverage.'),
  }))
}

/** Keep every source row in exports; collapse only presentation of nested profile records. */
export function groupReviewItems(items: UnifiedResultItem[]): UnifiedResultItem[] {
  const groups = new Map<string, UnifiedResultItem[]>()
  const result: UnifiedResultItem[] = []
  for (const item of items) {
    if (!item.reviewGroup) { result.push(item); continue }
    const key = JSON.stringify([item.scope, item.reviewGroup.family, item.reviewGroup.name, reviewClassification(item)])
    const group = groups.get(key)
    if (group) group.push(item)
    else { const rows = [item]; groups.set(key, rows); result.push(item) }
  }
  return result.map(item => {
    if (!item.reviewGroup) return item
    const rows = groups.get(JSON.stringify([item.scope, item.reviewGroup.family, item.reviewGroup.name, reviewClassification(item)]))!
    const title = item.reviewGroup.family === 'waf_profile' ? 'WAF profile: ' + item.reviewGroup.name : item.reviewGroup.name
    return { ...item, sourceName: title, sourceRecordCount: rows.length,
      detail: rows.length + ' source records; ' + (reviewClassification(item) === 'Reference only' ? 'retained for reference.' : 'review underlying evidence and consumers.'),
      attributes: { records: rows.map(row => ({ source: row.sourceName, reason: row.detail, technical_disposition: row.disposition, ...row.attributes })) } }
  })
}

export function reviewSummary(items: UnifiedResultItem[]): UnifiedScopeFamily[] {
  const groups = new Map<string, UnifiedScopeFamily>()
  for (const item of items) {
    const entry = groups.get(item.category) ?? { family: item.category, label: item.category, ready: 0, needsMapping: 0, manual: 0, referenceOnly: 0, total: 0 }
    const n = item.sourceRecordCount ?? 1
    const status = reviewClassification(item)
    entry.total += n
    if (status === 'Ready') entry.ready += n
    else if (status === 'Needs input') entry.needsMapping += n
    else if (status === 'Reference only') entry.referenceOnly = (entry.referenceOnly ?? 0) + n
    else entry.manual += n
    groups.set(item.category, entry)
  }
  return [...groups.values()].sort((a,b) => b.total - a.total || a.label.localeCompare(b.label))
}

export function matchesSelectedCategory(item: PlanItemLike, categories?: string[]): boolean {
  return categories === undefined || categories.includes(friendlyFamilyLabel(itemFamilyKey(item)))
}

export function normalizeItemSettings(raw: unknown): Record<string, unknown> {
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

export function itemFamilyKey(item: PlanItemLike): string {
  return item.review_group?.family || item.family || item.source_object_type || item.source_kind || 'other'
}

export function summarizePreparedScope(items: PlanItemLike[]): UnifiedScopeFamily[] {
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

export function summarizePlanItems(items: PlanItemLike[], configByItemKey?: Map<string, Record<string, unknown>>) {
  const convertedMap = new Map<string, number>()
  const excludedMap = new Map<string, { count: number; reason: string }>()
  const convertedItems: UnifiedResultItem[] = []
  const excludedItems: UnifiedResultItem[] = []
  let convertedTotal = 0
  let excludedCount = 0

  for (const item of items) {
    const disp = item.render_disposition ?? ''
    const status = item.status ?? ''
    const hasBlockers = Boolean(item.blockers?.length || item.blocking_reasons?.length || item.render_blockers?.length)
    const isIncluded = item.review_classification !== 'REFERENCE_ONLY' && !hasBlockers && (disp ? ['CREATE', 'CONFIGURE', 'REUSE'].includes(disp) : status === 'READY')
    const familyKey = itemFamilyKey(item)
    const label = friendlyFamilyLabel(familyKey)
    const scope = item.source_vdom || item.source_scope || undefined
    const targetScope = item.target_scope || item.target_vdom || item.target_vsys || undefined
    if (isIncluded) {
      convertedTotal += 1
      convertedMap.set(label, (convertedMap.get(label) ?? 0) + 1)
      const mergedAttributes: Record<string, unknown> = {
        ...normalizeItemSettings((item.item_key || item.key) ? configByItemKey?.get((item.item_key || item.key)!) : undefined),
        ...normalizeItemSettings(item.configuration),
        ...normalizeItemSettings(item.settings),
        ...(item.source_policy_id != null ? { source_policy_id: item.source_policy_id } : {}),
        ...(item.dependencies?.length ? { dependencies: item.dependencies } : {}),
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
        reviewClassification: 'Ready',
        detail: targetScope ? `Scope: ${targetScope}` : '',
        attributes: Object.keys(mergedAttributes).length > 0 ? mergedAttributes : undefined,
        commands: Array.isArray(item.commands) ? item.commands : undefined,
      })
    } else {
      excludedCount += 1
      const reasons = [...new Set([
        ...(item.blockers ?? []), ...(item.blocking_reasons ?? []), ...(item.render_blockers ?? []),
        ...(!item.blocking_reasons?.length && !item.render_blockers?.length ? item.warnings ?? [] : []), ...(item.reasons ?? []), item.reason,
      ].filter((reason): reason is string => Boolean(reason)))]
      const disabledSource = item.export_category === 'DISABLED_SOURCE'
      const reasonText = item.review_reason || (disabledSource ? 'Disabled source route — intentionally omitted; not activated on target' : disp === 'NOT_APPROVED' && !reasons.length ? 'Not selected for this export' : reasons.join('; ')
        || (item.export_category ? item.export_category.toLowerCase().replaceAll('_', ' ') : '')
        || (disp === 'BLOCK' ? 'Unsupported or blocked dependency' : 'Requires manual configuration'))
      const existing = excludedMap.get(label)
      if (existing) {
        existing.count += 1
        if (existing.reason !== reasonText) existing.reason = 'Multiple reasons — see item details'
      } else excludedMap.set(label, { count: 1, reason: reasonText })
      excludedItems.push({
        category: label,
        family: familyKey,
        sourceName: item.source_name || '—',
        targetName: item.target_name || '—',
        scope,
        disposition: disabledSource ? 'SKIP' : hasBlockers && ['CREATE', 'CONFIGURE', 'REUSE'].includes(disp) ? 'BLOCK' : disp || status || 'MANUAL',
        detail: reasonText,
        reviewClassification: classifyPlanItem(item, false),
        reviewGroup: item.review_group,
        attributes: { ...normalizeItemSettings(item.configuration), ...(item.dependencies?.length ? { dependencies: item.dependencies } : {}),
          ...(item.review_usage ? { usage: item.review_usage, known_consumers: item.review_consumers ?? [] } : {}),
          ...(item.source_path ? { source_path: item.source_path, source_line: item.source_line, parent_objects: item.parent_objects, extraction_status: item.extraction_status } : {}),
          ...(reasons.length ? { technical_reasons: reasons } : {}) },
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

export function resolveSimpleStatus(planStatus: string | undefined, convertedTotal: number, excludedCount: number): UnifiedConversionResult['status'] {
  if (planStatus === 'BLOCKED') return 'BLOCKED'
  if (planStatus === 'NEEDS_INPUT') return 'NEEDS_INPUT'
  if (excludedCount > 0 || (planStatus && !['READY', 'READY_NO_CHANGES'].includes(planStatus))) return 'PARTIAL'
  if (planStatus === 'READY_NO_CHANGES' || convertedTotal === 0) return 'NO_CHANGES'
  return 'READY'
}

export function statusLabelFor(status: UnifiedConversionResult['status']): string {
  if (status === 'BLOCKED') return 'Blocked — resolve unsafe or unsupported configuration'
  if (status === 'NEEDS_INPUT') return 'Input required — complete target mappings'
  if (status === 'NO_CHANGES') return 'No exportable changes'
  if (status === 'PARTIAL') return 'Partial candidate — review exclusions'
  return 'Candidate generated — device validation pending'
}

function applyNestedOption(target: Record<string, unknown>, path: string, value: string) {
  const parts = path.split('.')
  if (parts.some((part) => ['__proto__', 'constructor', 'prototype'].includes(part))) throw new Error('Invalid mapping field path')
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

export function buildOptionsFromValues(base: Record<string, unknown>, values: Record<string, string>): Record<string, unknown> {
  const clone = JSON.parse(JSON.stringify(base)) as Record<string, unknown>
  for (const [key, value] of Object.entries(values)) {
    const trimmed = value.trim()
    if (!trimmed) continue
    applyNestedOption(clone, key, trimmed)
  }
  return clone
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

export function detectFieldRole(key: string, targetField?: string, label?: string): UnifiedFieldRole {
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

export function isMappingField(key: string, sourceKind?: string | null): boolean {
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

export function sourceNameFromKey(key: string, role: UnifiedFieldRole): string | undefined {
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

export function extractGenericRequirements(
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

/** Select roots by family; dependencies and atomic approval groups must be complete.
 * The signed backend approval remains authoritative.
 */
export function expandGenericDispositionSelection(
  items: Array<PlanItemLike & { key: string; dependencies: string[]; render_disposition: string; approval_group?: string | null }>,
  categories?: string[],
): string[] {
  const byKey = new Map(items.map((item) => [item.key, item]))
  const groups = new Map<string, string[]>()
  const children = new Map<string, string[]>()
  for (const item of items) {
    if (item.approval_group) groups.set(item.approval_group, [...(groups.get(item.approval_group) ?? []), item.key])
    for (const dependency of item.dependencies) children.set(dependency, [...(children.get(dependency) ?? []), item.key])
  }
  const blocked = new Set<string>()
  const queue: string[] = []
  const block = (key: string) => { if (!blocked.has(key)) { blocked.add(key); queue.push(key) } }
  for (const item of items) {
    if (!['CREATE', 'CONFIGURE', 'REUSE'].includes(item.render_disposition) || item.blockers?.length ||
        item.blocking_reasons?.length || item.dependencies.some((dep) => !byKey.has(dep))) block(item.key)
  }
  const expandedGroups = new Set<string>()
  const propagate = () => {
    for (const key of queue) {
      for (const child of children.get(key) ?? []) block(child)
      const group = byKey.get(key)?.approval_group
      if (group && !expandedGroups.has(group)) {
        expandedGroups.add(group)
        for (const sibling of groups.get(group) ?? []) block(sibling)
      }
    }
  }
  propagate()
  const indegree = new Map<string, number>()
  const topological: string[] = []
  for (const item of items) if (!blocked.has(item.key)) {
    indegree.set(item.key, item.dependencies.length)
    if (!item.dependencies.length) topological.push(item.key)
  }
  for (const key of topological) for (const child of children.get(key) ?? []) {
    const current = indegree.get(child)
    if (current === undefined) continue
    const remaining = current - 1
    indegree.set(child, remaining)
    if (remaining === 0) topological.push(child)
  }
  for (const [key, count] of indegree) if (count > 0) block(key)
  propagate()
  const chosen = new Set<string>()
  const pending = items.filter((item) => !blocked.has(item.key) && matchesSelectedCategory(item, categories)).map((item) => item.key)
  const chosenGroups = new Set<string>()
  for (const key of pending) {
    if (chosen.has(key)) continue
    const item = byKey.get(key)
    if (!item || blocked.has(key)) throw new Error('Selection has blocked prerequisites')
    chosen.add(key)
    pending.push(...item.dependencies)
    if (item.approval_group && !chosenGroups.has(item.approval_group)) {
      chosenGroups.add(item.approval_group)
      pending.push(...(groups.get(item.approval_group) ?? []))
    }
  }
  if (categories !== undefined && chosen.size === 0) throw new Error('Selected categories contain no dependency-complete exportable items')
  return items.filter((item) => chosen.has(item.key)).map((item) => item.key)
}

export function buildStandardPreparedState(
  pairId: string,
  targetLabel: string,
  fields: UnifiedMatchField[],
  items: PlanItemLike[],
  raw: unknown,
  options?: {
    isReady?: (item: PlanItemLike) => boolean
    manualCountOverride?: number
  },
) {
  const isReady = options?.isReady ?? ((item: PlanItemLike) =>
    ['CREATE', 'CONFIGURE', 'REUSE'].includes(item.render_disposition ?? '') && !(item.blockers?.length ?? 0) && !(item.blocking_reasons?.length ?? 0))
  const readyCount = items.filter(isReady).length
  const manualCount = options?.manualCountOverride ?? items.filter((item) => ['MANUAL', 'UNSUPPORTED', 'SKIP'].includes(item.render_disposition ?? '')).length
  return {
    pairId,
    targetLabel,
    fields,
    scopeFamilies: summarizePreparedScope(items),
    readyCount,
    blockedCount: Math.max(0, items.length - readyCount - manualCount),
    manualCount,
    totalCount: items.length,
    raw,
  }
}

export function decisionRequirementsToGeneric(
  decisions: Array<{ key: string; family?: string; source_name?: string; mode?: string; value?: unknown }> | undefined,
): GenericRequirementInput[] {
  return (decisions ?? []).map((d) => ({
    key: d.key,
    label: `${d.source_name ?? d.key} (${d.family ?? 'setting'})`,
    source_kind: d.family,
    source_name: d.source_name,
    value: d.mode === 'AUTO' ? 'AUTO' : d.value,
  }))
}

export function migrationArtifactExpiry(artifact: unknown): number | undefined {
  const expiry = (artifact as { expires_at?: unknown } | null)?.expires_at
  return typeof expiry === 'number' && Number.isFinite(expiry) ? expiry : undefined
}

export function buildFileBundleConversionResult(
  pairId: string,
  targetLabel: string,
  report: { items?: PlanItemLike[]; plan_status?: string; coverage?: CoverageReview } | undefined,
  files: Record<string, { content: string }> | undefined,
  downloads: UnifiedConversionResult['downloads'],
  artifact?: unknown,
): UnifiedConversionResult {
  const summary = summarizePlanItems([...(report?.items ?? []), ...(pairId.startsWith('fortigate_to_') ? coverageReviewRows(report?.coverage) : [])])
  const status = resolveSimpleStatus(report?.plan_status, summary.convertedTotal, summary.excludedCount)
  const fileEntries = Object.entries(files ?? {})
  const previewText = fileEntries.map(([name, file]) => `# === ${name} ===\n${file.content}`).join('\n\n')
  return {
    pairId,
    targetLabel,
    status,
    statusLabel: statusLabelFor(status),
    ...summary,
    commandCount: fileEntries.length,
    commandPreview: previewText,
    downloads,
    expiresAt: migrationArtifactExpiry(artifact),
  }
}

export function buildCommandTextConversionResult(
  pairId: string,
  targetLabel: string,
  report: { items?: PlanItemLike[]; plan_status?: string; coverage?: CoverageReview } | undefined,
  commandCount: number,
  commandPreview: string,
  downloads: UnifiedConversionResult['downloads'],
  artifact?: unknown,
): UnifiedConversionResult {
  const summary = summarizePlanItems([...(report?.items ?? []), ...(pairId.startsWith('fortigate_to_') ? coverageReviewRows(report?.coverage) : [])])
  const status = resolveSimpleStatus(report?.plan_status, summary.convertedTotal, summary.excludedCount)
  return {
    pairId,
    targetLabel,
    status,
    statusLabel: statusLabelFor(status),
    ...summary,
    commandCount,
    commandPreview,
    downloads,
    expiresAt: migrationArtifactExpiry(artifact),
  }
}
