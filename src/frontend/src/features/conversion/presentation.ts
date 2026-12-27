import type { ConversionDiagnostic, ConversionItem, ConversionItemStatus, ConversionMappingField } from './types'

export function conversionLabel(value: string) {
  const acronyms: Record<string, string> = { vpn: 'VPN', nat: 'NAT', dhcp: 'DHCP', ipsec: 'IPsec', ike: 'IKE' }
  if (acronyms[value]) return acronyms[value]
  return value.replace(/[_-]+/g, ' ').replace(/^./, letter => letter.toUpperCase())
}

/** Preserve backend-owned option paths and typed values, including false and zero. */
export function mappingPatch(fields: ConversionMappingField[], valueFor: (field: ConversionMappingField) => unknown) {
  const patch: Record<string, unknown> = Object.create(null)
  for (const field of fields) {
    const path = field.mapping_path?.length ? field.mapping_path : [field.key]
    let node = patch
    for (const key of path.slice(0, -1)) {
      if (!Object.hasOwn(node, key)) node[key] = Object.create(null)
      node = node[key] as Record<string, unknown>
    }
    const value = valueFor(field)
    node[path[path.length - 1]] = value === '' || value === undefined ? null : value
  }
  return patch
}

export type EvidenceRowStatus = ConversionItemStatus | 'resolved' | 'unresolved' | 'warning' | 'error'

export interface EvidenceRow extends Omit<ConversionItem, 'status'> {
  status: EvidenceRowStatus
  rowKind: 'configuration' | 'mapping' | 'finding'
  mappings: ConversionMappingField[]
  findings: ConversionDiagnostic[]
}

const sourceKey = (family: string, scope: string | null | undefined, name: string | null | undefined) =>
  JSON.stringify([family, scope ?? '', name ?? ''])

/** Associate evidence only where scoped identity is unambiguous. Unmatched actionable
 * evidence stays accessible in the same inventory, without inventing conversion items. */
export function evidenceRows(items: ConversionItem[], mappings: ConversionMappingField[], diagnostics: ConversionDiagnostic[]): EvidenceRow[] {
  const rows: EvidenceRow[] = items.map(item => ({ ...item, rowKind: 'configuration', mappings: [], findings: [] }))
  const bySource = new Map<string, EvidenceRow[]>()
  const byItem = new Map<string, EvidenceRow>()
  for (const row of rows) {
    const key = sourceKey(row.family, row.source_scope, row.source_name)
    const group = bySource.get(key)
    if (group) group.push(row)
    else bySource.set(key, [row])
    byItem.set(row.key, row)
  }
  const unmatched = new Map<string, EvidenceRow>()
  for (const field of mappings) {
    const key = sourceKey(field.family, field.source_scope, field.source_name)
    const matches = field.source_name ? bySource.get(key) ?? [] : []
    if (matches.length === 1) {
      matches[0].mappings.push(field)
      continue
    }
    // Global, ambiguous, and absent source rows still need editable mappings.
    let row = unmatched.get(key)
    if (!row) {
      row = { key: 'mapping:' + key, rowKind: 'mapping', family: field.family || 'general',
        source_name: field.source_name || 'Conversion settings', source_scope: field.source_scope || '',
        source_kind: 'mapping', target_kind: '', target_name: '', status: 'resolved',
        dependencies: [], mappings: [], findings: [] }
      unmatched.set(key, row)
      rows.push(row)
    }
    row.mappings.push(field)
    if (field.status !== 'resolved') {
      if (field.required) row.status = 'needs_input'
      else if (row.status === 'resolved') row.status = 'unresolved'
    }
  }
  const seen = new Set<string>()
  for (const finding of diagnostics) {
    // Routine informational diagnostics remain in the exported report.
    if (finding.severity === 'info') continue
    const identity = JSON.stringify([finding.code, finding.severity, finding.family, finding.source_scope,
      finding.source_name, finding.target_kind, finding.target_name, finding.message, finding.dependencies])
    if (seen.has(identity)) continue
    seen.add(identity)
    const matches = (finding.source_name ? bySource.get(sourceKey(finding.family, finding.source_scope, finding.source_name)) ?? [] : [])
      .filter(row => (!finding.target_name || row.target_name === finding.target_name) &&
        (!finding.target_kind || row.target_kind === finding.target_kind))
    // Explicit affected item keys can identify cross-family dependency findings.
    const affected = finding.dependencies.map(key => byItem.get(key)).filter((row): row is EvidenceRow => !!row)
    const targets = affected.length ? [...new Set(affected)] : matches.length === 1 ? matches : []
    if (targets.length) {
      for (const row of targets) row.findings.push(finding)
      continue
    }
    const key = JSON.stringify([finding.family, finding.source_scope, finding.source_name, finding.target_kind, finding.target_name])
    const rowKey = 'finding:' + key
    let row = unmatched.get(rowKey)
    if (!row) {
      row = { key: rowKey, rowKind: 'finding', family: finding.family || 'general',
        source_name: finding.source_name || 'Conversion', source_scope: finding.source_scope,
        source_kind: 'finding', target_kind: finding.target_kind, target_name: finding.target_name,
        status: finding.severity, dependencies: [], mappings: [], findings: [] }
      unmatched.set(rowKey, row)
      rows.push(row)
    }
    row.findings.push(finding)
    if (finding.severity === 'error') row.status = 'error'
  }
  return rows
}
