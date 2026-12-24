import {
  cellSummary,
  topologyRowIdentity,
  type ReportRow,
} from '../reportFormatting.ts'

// Display order only: source rows, names, scoped IDs and edges are unchanged.
const interfaceNameCollator = new Intl.Collator('en', { numeric: true, sensitivity: 'base' })

export function compareInterfaceNames(left: ReportRow, right: ReportRow): number {
  return interfaceNameCollator.compare(String(left.name ?? left.interface ?? ''), String(right.name ?? right.interface ?? ''))
}

function reportedInteger(value: unknown, min: number, max: number): number | null {
  if (typeof value !== 'number' && !(typeof value === 'string' && /^\d+$/.test(value.trim()))) return null
  const n = Number(value)
  return Number.isSafeInteger(n) && n >= min && n <= max ? n : null
}

function childInterfaceOrder(row: ReportRow): number | null {
  // Junos logical unit numbers are not necessarily VLAN IDs.
  const unit = reportedInteger(row.unit, 0, Number.MAX_SAFE_INTEGER)
  const kind = String(row.kind ?? row.interface_family ?? row.interface_type ?? row.type ?? row.object_family ?? '').toLowerCase().replace(/[-_\s]/g, '')
  // Do not mistake a VPN, zone or loopback's other numeric metadata for a VLAN tag.
  if (!['zone', 'vpn', 'ipsec', 'tunnel', 'loopback'].some(part => kind.includes(part))) {
    for (const value of [row.vlanid, row.vlan_id, row.tag]) {
      const tag = reportedInteger(value, 1, 4094)
      if (tag !== null) return tag
    }
  }
  if (unit !== null) return unit
  // A numeric suffix is an ordering hint only for an explicitly identified
  // sub-interface, never a synthesized VLAN ID or an inferred attachment.
  if (kind.includes('subinterface') || kind === 'sub') {
    return reportedInteger(/\.(\d+)$/.exec(String(row.name ?? row.interface ?? ''))?.[1], 0, Number.MAX_SAFE_INTEGER)
  }
  return null
}

/** Sort siblings only. Unnumbered children retain natural name order; numbered
 * logical children follow, ordered by reported tag/unit then natural name.
 * Partitioning first keeps the comparator transitive for mixed child types.
 */
export function compareTopologySiblings(left: ReportRow, right: ReportRow): number {
  const a = childInterfaceOrder(left)
  const b = childInterfaceOrder(right)
  if (a === null && b !== null) return -1
  if (a !== null && b === null) return 1
  if (a !== null && b !== null && a !== b) return a < b ? -1 : 1
  return compareInterfaceNames(left, right)
}

export function interfaceTopologyRows(inventory: ReportRow[], topology: ReportRow[]) {
  const topologyByName = new Map<unknown, number>()
  for (const item of topology) {
    if (item.name != null) topologyByName.set(item.name, (topologyByName.get(item.name) ?? 0) + 1)
  }
  const inventoryByName = new Map<unknown, ReportRow[]>()
  for (const item of inventory) {
    if (item.name == null) continue
    let list = inventoryByName.get(item.name)
    if (!list) { list = []; inventoryByName.set(item.name, list) }
    list.push(item)
  }
  return topology.map((row) => {
    // A Phase 1 definition and its tunnel interface may have the same scoped name.
    // They are distinct source records; never copy interface fields/identity into the VPN row.
    if (row.kind === 'vpn' || (typeof row.topology_id === 'string' && row.topology_id.startsWith('vpn:'))) return row
    if (row.name == null || (row.object_family != null && row.object_family !== 'interface')) return row
    const candidates = inventoryByName.get(row.name)
    if (!candidates?.length) return row
    const rowScope = row.vdom ?? row.scope
    const rowIdentity = Array.isArray(row.source_identity) ? JSON.stringify(row.source_identity) : null
    const uniqueByName = topologyByName.get(row.name) === 1 && candidates.length === 1
    let match: ReportRow | null = null
    for (const item of candidates) {
      const itemScope = item.vdom ?? item.scope
      const itemIdentity = Array.isArray(item.source_identity) ? JSON.stringify(item.source_identity) : null
      if (rowIdentity && itemIdentity) {
        if (rowIdentity !== itemIdentity) continue
      } else {
        const matched = rowScope != null && itemScope != null ? rowScope === itemScope : uniqueByName
        if (!matched) continue
      }
      if (match !== null) return row
      match = item
    }
    if (!match) return row
    const merged: ReportRow = { ...row }
    const topologyFields = new Set([
      'topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth',
      'topology_relation_type', 'topology_issues', 'topology_relationships',
    ])
    for (const key in match) {
      // Name-only fallback is useful for display but is not proof of a
      // navigable identity. Preserve any identity already carried by topology.
      if (key === 'object_id' && !(rowIdentity && Array.isArray(match.source_identity)) &&
          (rowScope == null || (match.vdom ?? match.scope) == null)) continue
      if (Object.hasOwn(match, key) && key !== 'Source section' && !topologyFields.has(key)) merged[key] = match[key]
    }
    merged['Source section'] = row['Source section']
    return merged
  })
}

export function interfaceTopologyViewRows(
  allowedRows: ReportRow[],
  matchingRows: ReportRow[],
  options: { searching: boolean; collapsedIds: Set<string>; sortKey?: string | null; ascending?: boolean },
): ReportRow[] {
  const rowIndexes = new Map(allowedRows.map((row, index) => [row, index]))
  const rowId = (row: ReportRow) => topologyRowIdentity(row, rowIndexes.get(row) ?? 0)
  const allIds = new Map(allowedRows.map((row) => [rowId(row), row]))
  const visibleIds = new Set(matchingRows.map(rowId))
  if (options.searching) {
    for (const row of matchingRows) {
      let parentId = typeof row.topology_parent_id === 'string' ? row.topology_parent_id : null
      const ancestors = new Set<string>()
      while (parentId && allIds.has(parentId) && !visibleIds.has(parentId) && !ancestors.has(parentId)) {
        ancestors.add(parentId)
        visibleIds.add(parentId)
        const parent = allIds.get(parentId)!
        parentId = typeof parent.topology_parent_id === 'string' ? parent.topology_parent_id : null
      }
    }
  }
  const candidates = allowedRows.filter((row, index) => visibleIds.has(topologyRowIdentity(row, index)))
  const candidateIds = new Set(candidates.map(rowId))
  const children = new Map<string, ReportRow[]>()
  for (const row of candidates) {
    const parentId = typeof row.topology_parent_id === 'string' ? row.topology_parent_id : ''
    const group = children.get(parentId) ?? []
    group.push(row)
    children.set(parentId, group)
  }
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' })
  const compare = (left: ReportRow, right: ReportRow) => {
    const key = options.sortKey
    if (!key) return 0
    const text = (row: ReportRow) => {
      const value = row[key]
      return value == null ? '' : typeof value === 'object' ? cellSummary(value) : String(value)
    }
    const a = text(left)
    const b = text(right)
    const aNumber = a === '' ? Number.NaN : Number(a)
    const bNumber = b === '' ? Number.NaN : Number(b)
    const order = !Number.isNaN(aNumber) && !Number.isNaN(bNumber) ? aNumber - bNumber : collator.compare(a, b)
    return order * (options.ascending === false ? -1 : 1)
  }
  const ordered: ReportRow[] = []
  const visited = new Set<string>()
  const visit = (siblings: ReportRow[], roots = false) => {
    siblings.sort(options.sortKey ? compare : roots ? compareInterfaceNames : compareTopologySiblings)
    for (const row of siblings) {
      const id = rowId(row)
      if (visited.has(id)) continue
      visited.add(id)
      ordered.push(row)
      if (!options.searching && options.collapsedIds.has(id)) continue
      visit(children.get(id) ?? [])
    }
  }
  const roots = candidates.filter((row) => !candidateIds.has(String(row.topology_parent_id ?? '')))
  visit(roots.length ? roots : candidates, true)
  return ordered
}
