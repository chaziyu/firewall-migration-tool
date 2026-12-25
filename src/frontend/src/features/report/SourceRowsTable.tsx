import { useMemo } from 'react'
import { isPolicyDefaultSection } from './schemas/policyColumns'
import { addressKindLabel } from './objects/objectTypes'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import { estimateColumnWidthPx, fieldLabel, tableColumnLabel } from './presentation/columns'
import {
  inventoryDisplayText,
  coverageStatusLabel,
  isCoverageSection,
  cellSummary,
  cellTooltip,
  columnWidth,
  interfaceAddressDisplay,
  interfaceDisabledCell,
  interfaceReviewLabel,
  isInterfaceSection,
  inventoryCellTone,
  inventoryReviewLabel,
  isMonoColumn,
  rowSemanticClass,
  topologyRowIdentity,
} from './reportFormatting'

type ReportRowRecord = Record<string, unknown>

function emptySubsectionMessage(subsection: string): string {
  const messages: Record<string, string> = {
    wireless_wtps: 'No managed FortiAPs configured.',
    wireless_vaps: 'No SSIDs configured.',
    wtp_profiles: 'No FortiAP profiles configured.',
    wids_profiles: 'No WIDS profiles configured.',
    managed_switches: 'No managed FortiSwitches configured.',
    switch_port_policies: 'No port policies configured.',
    nac_policies: 'No NAC policies configured.',
    fctems: 'No FortiClient EMS connector settings reported.',
  }
  return messages[subsection] ?? 'No reported entries in this subsection.'
}


export function SourceRowsTable({
  rows,
  columns,
  selected,
  hasSource,
  totalCount,
  emptyMessage,
  topology,
  subsection = '',
  vendor = '',
  sortCol = null,
  sortAsc = true,
  onSort,
  onSelect,
  collapsedTopologyIds,
  onToggleTopology,
}: {
  rows: ReportRowRecord[]
  columns: string[]
  selected: ReportRowRecord | null
  hasSource: boolean
  totalCount?: number
  emptyMessage?: string
  topology: boolean
  subsection?: string
  vendor?: string
  sortCol?: string | null
  sortAsc?: boolean
  onSort?: (col: string) => void
  onSelect: (row: ReportRowRecord) => void
  collapsedTopologyIds?: Set<string>
  onToggleTopology?: (id: string) => void
}) {
  const hasSort = Boolean(onSort)
  const compactPolicy = isPolicyDefaultSection(subsection, vendor) || (['palo_alto', 'cisco_asa'].includes(vendor) && subsection === 'nat')
  const interfaceView = topology || isInterfaceSection(subsection)
  const issueColumn = columns.includes('name') ? 'name' : columns[0]
  const topologyConnectors = useMemo(() => {
    if (!topology) return new Map<string, { width: number; path: string }>()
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
  }, [rows, topology])
  const estimatedWidths = useMemo(() => Object.fromEntries(columns.map((key) => {
    const label = topology && key === 'name' ? 'Interface' : tableColumnLabel(key, subsection, vendor)
    return [key, estimateColumnWidthPx(key, rows, {
      label,
      flatStatus: true,
      policy: compactPolicy,
      getValue: (row: ReportRowRecord) => {
        const value = topology && key === 'name' ? row.display_name ?? row.name : row[key]
        return inventoryDisplayText(key, value, subsection)
      },
    })]
  })), [columns, rows, topology, subsection, vendor, compactPolicy])
  const tableColumns = useMemo<DataTableColumn<ReportRowRecord>[]>(() => columns.map((key) => {
    const label = topology && key === 'name' ? 'Interface' : tableColumnLabel(key, subsection, vendor)
    const fullLabel = topology && key === 'name' ? 'Interface' : fieldLabel(key)
    return {
      key,
      label,
      headerTitle: fullLabel,
      widthPx: estimatedWidths[key],
      widthKind: columnWidth(key),
      customIdentityCell: topology && key === 'name',
      mono: isMonoColumn(key),
      singleLine: compactPolicy && ['rule_order', 'policy_id', 'action', 'effective_action', 'nat', 'status', 'effective_status', 'disabled', 'enabled', 'inactive', 'effective_state', 'position', 'source_sequence', 'source_order'].includes(key),
      sortable: hasSort,
      cellText: (row) => key === 'address_kind' ? addressKindLabel(row) : (topology || subsection === 'interfaces') && ['ip', 'zone', 'security_zone', 'virtual_routers'].includes(key) && Array.isArray(row[key]) && row[key].length === 0 ? '—' : isCoverageSection(subsection) && ['status', 'extraction_status'].includes(key) ? coverageStatusLabel(row[key]) : isCoverageSection(subsection) && Array.isArray(row[key]) && row[key].length === 0 ? '—' : cellSummary(topology && key === 'ip'
        ? interfaceAddressDisplay(row[key])
        : topology && key === 'alias' && !String(row.alias ?? '').trim() ? row.description : row[key]),
      cellTitle: (row, summaryText) => cellTooltip(topology && key === 'ip'
        ? interfaceAddressDisplay(row[key])
        : topology && key === 'alias' && !String(row.alias ?? '').trim() ? row.description : row[key], summaryText),
      isMuted: (row) => {
        const value = topology && key === 'name' ? row.display_name ?? row.name
          : topology && key === 'alias' && !String(row.alias ?? '').trim() ? row.description : row[key]
        if (isCoverageSection(subsection) && (Array.isArray(value) && !value.length || ['status', 'extraction_status'].includes(key) && ['NOT_PRESENT', 'EMPTY_SECTION', 'IGNORED'].includes(String(value).toUpperCase()))) return true
        if (value == null || value === '') return true
        if (typeof value === 'object' && !Array.isArray(value)) return Object.keys(value).length === 0
        return false
      },
      renderCell: (row, _idx, summaryText) => {
        const value = topology && key === 'name' ? row.display_name ?? row.name : row[key]
        const issueLabel = interfaceView && key === issueColumn ? interfaceReviewLabel(row) : ''
        if (row.usage_status && (key === 'policy_references' || key === 'rule_references')) {
          return <button type="button" className="table-cell-action" aria-label={`${fieldLabel(key)} · ${row.name} · ${summaryText}`}
            onClick={event => { event.stopPropagation(); onSelect(row) }}>{summaryText}</button>
        }
        if (topology && key === 'name') {
          const identity = topologyRowIdentity(row, _idx)
          const childCount = Number(row.topology_child_count ?? 0)
          const depth = Math.max(0, Number(row.topology_depth ?? 0))
          const guide = topologyConnectors.get(identity)
          return <div className="topology-name-cell wrapped" style={{ marginInlineStart: `${depth * 16}px` }}>
            {guide && <svg className="topology-connector" aria-hidden="true" focusable="false" viewBox={`0 0 ${guide.width} 100`} preserveAspectRatio="none" style={{ left: `${-depth * 16}px`, width: `${guide.width}px` }}><path d={guide.path} /></svg>}
            {childCount > 0 ? <button type="button" className="topology-expand-toggle" aria-label={`${collapsedTopologyIds?.has(identity) ? 'Expand' : 'Collapse'} ${summaryText}; ${childCount} resolved direct children`} aria-expanded={!collapsedTopologyIds?.has(identity)} onClick={(event) => { event.stopPropagation(); onToggleTopology?.(identity) }}>{collapsedTopologyIds?.has(identity) ? '▸' : '▾'}</button> : <span className="topology-expand-spacer" aria-hidden="true" />}
            <button type="button" className="topology-secondary-cell" aria-label={`Select ${summaryText}`} onClick={(event) => { event.stopPropagation(); onSelect(row) }}>
              {row.name == null || row.name === '' ? summaryText : String(row.name)}
            </button>
            {childCount > 0 && <span className="topology-child-count">{childCount}</span>}
            {issueLabel && <span className="interface-issue-text" title={issueLabel}>{issueLabel === 'Topology issue' ? 'Issue' : issueLabel}<span className="visually-hidden">{issueLabel === 'Topology issue' ? ' (topology)' : ' (extraction coverage)'}</span></span>}
          </div>
        }
        const shownText = key === 'address_kind' ? addressKindLabel(row) : inventoryDisplayText(key, value, subsection, topology && key === 'ip' && !(Array.isArray(value) && !value.length) ? cellSummary(interfaceAddressDisplay(value)) : summaryText)
        if (topology && !issueLabel && ['alias', 'description', 'security_zone', 'sdwan_zone', 'vdom', 'scope', 'role', 'vrf'].includes(key)) return <span className="topology-secondary-cell">{shownText}</span>
        if (isCoverageSection(subsection) && ['status', 'extraction_status'].includes(key)) {
          const status = String(value ?? '').toUpperCase()
          const tone = status === 'PARSE_ERROR' ? 'danger' : ['PARTIAL', 'SOURCE_ONLY', 'MODEL_GAP', 'TYPED_WITH_RAW_EXTRA', 'UNSUPPORTED', 'UNKNOWN'].includes(status) ? 'warn' : ''
          return tone ? <span className={'fw-coverage-status-' + tone}>{shownText}</span> : shownText
        }
        if (isCoverageSection(subsection) && typeof value === 'number') return <span className="fw-coverage-number">{shownText}</span>
        if (interfaceView) {
          if (issueLabel) return <>{shownText}{' '}<span className="interface-issue-text" title={issueLabel}>{issueLabel}</span></>
          return interfaceDisabledCell(key, value) ? <span className="interface-disabled-text">{shownText}</span> : shownText
        }
        const tone = inventoryCellTone(key, value, subsection)
        const review = !isCoverageSection(subsection) && key === issueColumn ? inventoryReviewLabel(row, columns) : null
        const content = tone ? <span className={`inventory-tone-${tone}`}>{shownText}</span> : shownText
        return review ? <>{content}{' '}<span className={`inventory-tone-${review.tone} inventory-review-text`}>({review.text})</span></> : content
      },
    }
  }), [columns, estimatedWidths, topology, hasSort, collapsedTopologyIds, onToggleTopology, onSelect, topologyConnectors, subsection, interfaceView, issueColumn, vendor, compactPolicy])

  return (
    <DataTable
      layout="fill"
      rows={rows}
      totalCount={totalCount}
      columns={tableColumns}
      rowKey={(row, rowIndex) => topology ? topologyRowIdentity(row, rowIndex) : `${row.name ?? row.policy_id ?? rowIndex}-${rowIndex}`}
      resizable
      selectedRow={selected}
      onRowClick={(row) => onSelect(row)}
      rowClassName={(row) => rowSemanticClass(row, topology ? 'interface_topology' : subsection)}
      sortCol={sortCol}
      sortAsc={sortAsc}
      onSort={onSort}
      emptyMessage={hasSource ? 'No rows match the current filters.' : emptyMessage ?? emptySubsectionMessage(subsection)}
      ariaLabel="Source report rows"
      wrapClassName="report-table-wrap"
      tableClassName={`report-table fw-table${interfaceView ? ' interface-inventory-table' : ''}`}
      resetKey={columns.join('|')}
    />
  )
}
