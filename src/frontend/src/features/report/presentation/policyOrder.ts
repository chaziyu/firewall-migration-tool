import { isPolicyDefaultSection } from '../schemas/policyColumns.ts'
import type { ReportRow } from '../reportFormatting.ts'

type OrderSpec = { context: readonly string[]; fields: readonly string[] }

const ORDER_SPECS: Record<string, OrderSpec> = {
  fortigate: { context: ['vdom'], fields: ['rule_order'] },
  palo_alto: { context: ['scope', 'rulebase', 'rulebase_type', 'rulebase_position', 'device_group'], fields: ['rule_order'] },
  juniper_srx: { context: ['scope', 'policy_scope', 'source_zones', 'destination_zones'], fields: ['rule_order'] },
  cisco_ftd: { context: ['scope', 'domain_id', 'policy_id', 'policy_name', 'section'], fields: ['position', 'collection_order'] },
  cisco_asa: { context: ['scope', 'acl_name', 'name', 'binding', 'interface', 'direction'], fields: ['source_sequence', 'source_order'] },
}

// Rule numbers are local to their rulebase. Do not globally sort independent
// scopes, or infer order from a policy identifier or missing/ambiguous evidence.
function numericOrder(value: unknown): number | null {
  if (typeof value !== 'number' && typeof value !== 'string') return null
  if (typeof value === 'string' && !/^\d+$/.test(value.trim())) return null
  const order = Number(value)
  return Number.isSafeInteger(order) && order >= 0 ? order : null
}

function orderRun<T extends ReportRow>(rows: T[], fields: readonly string[]): T[] {
  for (const field of fields) {
    const indexed = rows.map(row => ({ row, order: numericOrder(row[field]) }))
    if (indexed.some(item => item.order === null)) continue
    if (new Set(indexed.map(item => item.order)).size !== indexed.length) continue
    return indexed.sort((a, b) => a.order! - b.order!).map(item => item.row)
  }
  return rows
}

export function defaultPolicyOrder<T extends ReportRow>(rows: T[], subsection: string, vendor?: string): T[] {
  if (!vendor || !isPolicyDefaultSection(subsection, vendor)) return rows
  // Check Point's backend traversal already represents package/layer/inline
  // nesting, including backup ordering evidence. Sorting its IDs would flatten it.
  const spec = ORDER_SPECS[vendor]
  if (!spec || rows.length < 2) return rows
  const contextKey = (row: T) => JSON.stringify(spec.context.map(key => row[key] ?? null))
  const ordered: T[] = []
  // Keep original rulebase block order, even if the source repeats a scope.
  let start = 0
  let previous = contextKey(rows[0])
  for (let end = 1; end <= rows.length; end += 1) {
    const next = end < rows.length ? contextKey(rows[end]) : null
    if (next === previous) continue
    ordered.push(...orderRun(rows.slice(start, end), spec.fields))
    start = end
    if (next !== null) previous = next
  }
  return ordered
}
