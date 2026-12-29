import type { ReactNode } from 'react'
import tableStyles from '../../../components/common/DataTable.module.css'
import { topologyRowIdentity } from '../reportFormatting'

type TreeRow = Record<string, unknown>
export type TopologyGuide = { width: number; path: string }

export function buildTopologyConnectors(rows: TreeRow[]): Map<string, TopologyGuide> {
  const byId = new Map(rows.map((row, index) => [topologyRowIdentity(row, index), row]))
  const idByRow = new Map(rows.map((row, index) => [row, topologyRowIdentity(row, index)]))
  const siblings = new Map<string, string[]>()
  for (let index = 0; index < rows.length; index += 1) {
    const row = rows[index]
    const parentId = typeof row.topology_parent_id === 'string' ? row.topology_parent_id : ''
    const ids = siblings.get(parentId) ?? []
    ids.push(topologyRowIdentity(row, index))
    siblings.set(parentId, ids)
  }
  const hasFollowingSibling = new Map<string, boolean>()
  for (const ids of siblings.values()) ids.forEach((id, index) => hasFollowingSibling.set(id, index < ids.length - 1))
  const guides = new Map<string, { width: number; path: string }>()
  for (let index = 0; index < rows.length; index += 1) {
    const row = rows[index]
    const id = topologyRowIdentity(row, index)
    const depth = Math.max(0, Number(row.topology_depth ?? 0))
    const parentId = typeof row.topology_parent_id === 'string' ? row.topology_parent_id : ''
    const segments: string[] = []
    if (siblings.get(id)?.length) segments.push(`M${depth * 16 + 8} 50 V100`)
    if (depth && parentId && byId.has(parentId)) {
      segments.push(`M${(depth - 1) * 16 + 8} 0 V50`)
      if (hasFollowingSibling.get(id)) segments.push(`M${(depth - 1) * 16 + 8} 50 V100`)
      segments.push(`M${(depth - 1) * 16 + 8} 50 H${depth * 16 + 8}`)
      let ancestor = byId.get(parentId)
      const visitedAncestors = new Set<string>([id])
      while (ancestor) {
        const ancestorId = idByRow.get(ancestor) ?? ''
        if (visitedAncestors.has(ancestorId)) break
        visitedAncestors.add(ancestorId)
        const ancestorDepth = Math.max(0, Number(ancestor.topology_depth ?? 0))
        if (ancestorDepth > 0 && hasFollowingSibling.get(ancestorId)) {
          segments.push(`M${(ancestorDepth - 1) * 16 + 8} 0 V100`)
        }
        const nextParentId = typeof ancestor.topology_parent_id === 'string' ? ancestor.topology_parent_id : ''
        ancestor = byId.get(nextParentId)
      }
    }
    if (segments.length) guides.set(id, { width: depth * 16 + 12, path: segments.join(' ') })
  }
  return guides
}

/** Shared tree identity renderer for interface and SD-WAN tables. */
export function renderTopologyIdentity({ identity, depth, childCount, guide, text, label, collapsed, onToggle, onSelect, issue }: {
  identity: string
  depth: number
  childCount: number
  guide?: TopologyGuide
  text: string
  label: string
  collapsed: boolean
  onToggle?: (id: string) => void
  onSelect: () => void
  issue?: ReactNode
}) {
  return <div className="topology-name-cell wrapped" style={{ marginInlineStart: `${depth * 16}px` }}>
    {guide && <svg className="topology-connector" aria-hidden="true" focusable="false" viewBox={`0 0 ${guide.width} 100`} preserveAspectRatio="none" style={{ left: `${-depth * 16}px`, width: `${guide.width}px` }}><path d={guide.path} /></svg>}
    {childCount > 0 ? <button type="button" className="topology-expand-toggle" aria-label={`${collapsed ? 'Expand' : 'Collapse'} ${label}; ${childCount} direct children`} aria-expanded={!collapsed} onClick={event => { event.stopPropagation(); onToggle?.(identity) }}>{collapsed ? '▸' : '▾'}</button> : <span className="topology-expand-spacer" aria-hidden="true" />}
    <button type="button" className={`topology-secondary-cell ${tableStyles.wrapCell}`} aria-label={`Select ${label}`} onClick={event => { event.stopPropagation(); onSelect() }}>{text}</button>
    {issue}
  </div>
}
