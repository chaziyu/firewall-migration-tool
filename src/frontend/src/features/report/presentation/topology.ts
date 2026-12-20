import {
  cellSummary,
  topologyRowIdentity,
  type ReportRow,
} from '../reportFormatting.ts'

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
  const visit = (siblings: ReportRow[]) => {
    if (options.sortKey) siblings.sort(compare)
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
  visit(roots.length ? roots : candidates)
  return ordered
}
