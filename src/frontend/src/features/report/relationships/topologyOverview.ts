import { networkText, type TopologyNode } from './networkModel.ts'
import { compareInterfaceNames, compareTopologySiblings } from '../presentation/topology.ts'

export type OverviewNode = TopologyNode & { kind: string; scope: string; parentId?: string }
export type TopologyGroup = { id: string; label: string; scope: string; kind: 'hierarchy' | 'standalone'; nodes: OverviewNode[] }
export const topologyScope = (node: TopologyNode) => networkText(node.row.scope ?? node.row.vdom)
export function topologyKind(node: TopologyNode) {
  const kind = networkText(node.row.kind ?? node.row.interface_family ?? node.row.object_family ?? node.row.type).toLowerCase()
  if (kind.includes('aggregate') || kind === 'ae') return 'Aggregate'
  if (kind.includes('switch')) return 'Switch'
  if (kind.includes('vlan') || kind.includes('subinterface') || kind.includes('sub-interface')) return 'VLAN / sub-interface'
  if (kind.includes('tunnel') || kind === 'vpn' || kind.includes('ipsec')) return 'VPN / tunnel'
  if (kind.includes('zone')) return 'Zone'
  if (['physical', 'ethernet'].includes(kind)) return 'Physical'
  return kind ? kind.replaceAll('_', ' ') : 'Other'
}

/** Build a bounded-view-friendly forest from stable reported hierarchy IDs.
 *  Cyclic edges are withheld, never converted into invented connections.
 */
export function buildTopologyOverview(nodes: TopologyNode[], scope: string, query: string, kind: string) {
  const all = new Map(nodes.map(n => [n.id, { ...n, scope: topologyScope(n), kind: topologyKind(n) }]))
  const scoped = [...all.values()].filter(n => !scope || n.scope === scope)
  const scopedIds = new Set(scoped.map(n => n.id))
  const parent = new Map<string, string>()
  for (const n of scoped) if (n.parentId && scopedIds.has(n.parentId) && n.parentId !== n.id) parent.set(n.id, n.parentId)
  // Linear traversal: remove each edge participating in a cycle, preserve other branches.
  const done = new Set<string>()
  const cyclic = new Set<string>()
  for (const n of scoped) {
    const path: string[] = []
    const seen = new Map<string, number>()
    let current: string | undefined = n.id
    while (current && !done.has(current)) {
      const repeated = seen.get(current)
      if (repeated !== undefined) {
        for (const id of path.slice(repeated)) { parent.delete(id); cyclic.add(id) }
        break
      }
      seen.set(current, path.length); path.push(current); current = parent.get(current)
    }
    for (const id of path) done.add(id)
  }
  const children = new Map<string, OverviewNode[]>()
  for (const n of scoped) {
    const pid = parent.get(n.id)
    if (!pid) continue
    const group = children.get(pid) ?? []
    group.push(n); children.set(pid, group)
  }
  for (const siblings of children.values()) siblings.sort((a, b) => compareTopologySiblings(a.row, b.row))
  const search = query.trim().toLowerCase()
  const matches = scoped.filter(n => (!kind || n.kind === kind) && (!search || [n.label, n.detail, n.scope, n.kind].join(' ').toLowerCase().includes(search)))
  const visible = new Set(matches.map(n => n.id))
  // Preserve context for search/type matches. Include explicit immediate children
  // of matched nodes, and ancestors; not every descendant of each ancestor.
  if (search || kind) {
    for (const n of matches) for (const child of children.get(n.id) ?? []) visible.add(child.id)
    for (const id of [...visible]) {
      let pid = parent.get(id)
      while (pid && !visible.has(pid)) { visible.add(pid); pid = parent.get(pid) }
    }
  }
  const roots = scoped.filter(n => visible.has(n.id) && (!parent.has(n.id) || !visible.has(parent.get(n.id)!)))
    .sort((a, b) => compareInterfaceNames(a.row, b.row))
  const hierarchies: TopologyGroup[] = [], standalone = new Map<string, TopologyGroup>()
  let links = 0
  for (const root of roots) {
    const connected = (children.get(root.id) ?? []).some(n => visible.has(n.id))
    if (connected) {
      const list: OverviewNode[] = []
      const stack = [root]
      while (stack.length) {
        const n = stack.pop()!
        const pid = parent.get(n.id)
        list.push({ ...n, parentId: pid && visible.has(pid) ? pid : undefined })
        if (n.id !== root.id) links++
        const kids = children.get(n.id) ?? []
        for (let i = kids.length - 1; i >= 0; i--) if (visible.has(kids[i].id)) stack.push(kids[i])
      }
      hierarchies.push({ id: 'hierarchy:' + root.id, label: root.label, scope: root.scope, kind: 'hierarchy', nodes: list })
    } else {
      const category = cyclic.has(root.id) ? 'Cycle / unresolved hierarchy' : root.parentId || root.row.topology_parent_id ? 'Attachment outside view / unresolved' : root.kind + ' · standalone'
      const key = JSON.stringify([root.scope, category])
      let group = standalone.get(key)
      if (!group) { group = { id: 'standalone:' + key, label: category, scope: root.scope, kind: 'standalone', nodes: [] }; standalone.set(key, group) }
      group.nodes.push({ ...root, parentId: undefined })
    }
  }
  const groups = [...hierarchies, ...standalone.values()]
  return { groups, total: scoped.length, matching: matches.length, visible: visible.size, links, cyclic: cyclic.size,
    kinds: [...new Set(scoped.map(n => n.kind))].sort() }
}

/** Keep a hierarchy root visible on every page. An off-page parent is
 *  described explicitly, not joined to the wrong root. */
export const TOPOLOGY_PAGE_SIZE = 12
export function topologyGroupPage(group: TopologyGroup, requestedPage: number) {
  const hierarchy = group.kind === 'hierarchy'
  const items = hierarchy ? group.nodes.slice(1) : group.nodes
  const pages = Math.max(1, Math.ceil(items.length / TOPOLOGY_PAGE_SIZE))
  const page = Math.max(0, Math.min(requestedPage, pages - 1))
  const slice = items.slice(page * TOPOLOGY_PAGE_SIZE, (page + 1) * TOPOLOGY_PAGE_SIZE)
  return { nodes: hierarchy ? [group.nodes[0], ...slice] : slice, page, pages }
}

/** Distinguish source record families without changing the broad type filter. */
export function topologyRecordLabel(node: TopologyNode) {
  if (node.row.kind === 'vpn' || networkText(node.row.topology_id).startsWith('vpn:')) return 'IPsec Phase 1'
  if (topologyKind(node) === 'VPN / tunnel') return node.row.object_family === 'ipsec-tunnel' ? 'IPsec tunnel definition' : 'Tunnel interface'
  return topologyKind(node)
}

/** Display-only normalization of valid IPv4 address/netmask pairs. */
export function topologyAddress(value: unknown): string {
  if (Array.isArray(value)) return value.map(topologyAddress).filter(Boolean).join(', ')
  const raw = networkText(value)
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})$/.exec(raw.trim())
  if (!match) return raw
  const octets = (ip: string) => ip.split('.').map(Number)
  const address = octets(match[1]), mask = octets(match[2])
  if ([...address, ...mask].some(n => n < 0 || n > 255)) return raw
  const bits = mask.map(n => n.toString(2).padStart(8, '0')).join('')
  if (!/^1*0*$/.test(bits)) return raw
  return match[1] + '/' + bits.replace(/0/g, '').length
}
