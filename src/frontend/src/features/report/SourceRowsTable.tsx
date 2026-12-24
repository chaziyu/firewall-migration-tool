import { useMemo } from 'react'
import { DataTable, type DataTableColumn } from '../../components/common/DataTable'
import {
  cellBadgeVariant,
  cellSummary,
  cellTooltip,
  columnWidth,
  estimateColumnWidthPx,
  fieldLabel,
  isMonoColumn,
  rowSemanticClass,
  tableColumnLabel,
} from './reportPresentation'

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
  }
  return messages[subsection] ?? 'No reported entries in this subsection.'
}

const SOURCE_ROW_HEIGHT = 30
const SOURCE_WRAPPED_ROW_HEIGHT = 44

export function SourceRowsTable({
  rows,
  columns,
  selected,
  hasSource,
  topology,
  subsection = '',
  wrapRows = false,
  sortCol = null,
  sortAsc = true,
  onSort,
  onSelect,
}: {
  rows: ReportRowRecord[]
  columns: string[]
  selected: ReportRowRecord | null
  hasSource: boolean
  topology: boolean
  subsection?: string
  wrapRows?: boolean
  sortCol?: string | null
  sortAsc?: boolean
  onSort?: (col: string) => void
  onSelect: (row: ReportRowRecord) => void
}) {
  const hasSort = Boolean(onSort)
  const estimatedWidths = useMemo(() => Object.fromEntries(columns.map((key) => {
    const label = topology && key === 'name' ? 'Interface' : tableColumnLabel(key)
    return [key, estimateColumnWidthPx(key, rows, {
      label,
      getValue: (row: ReportRowRecord) => (topology && key === 'name' ? row.display_name ?? row.name : row[key]),
    })]
  })), [columns, rows, topology])
  const tableColumns = useMemo<DataTableColumn<ReportRowRecord>[]>(() => columns.map((key) => {
    const label = topology && key === 'name' ? 'Interface' : tableColumnLabel(key)
    const fullLabel = topology && key === 'name' ? 'Interface' : fieldLabel(key)
    return {
      key,
      label,
      headerTitle: fullLabel,
      widthPx: estimatedWidths[key],
      widthKind: columnWidth(key),
      mono: isMonoColumn(key),
      sortable: hasSort,
      cellText: (row) => cellSummary(topology && key === 'name' ? row.display_name ?? row.name : row[key]),
      cellTitle: (row, summaryText) => cellTooltip(topology && key === 'name' ? row.display_name ?? row.name : row[key], summaryText),
      isMuted: (row) => {
        const value = topology && key === 'name' ? row.display_name ?? row.name : row[key]
        if (value == null) return true
        if (typeof value === 'object' && !Array.isArray(value)) return Object.keys(value).length === 0
        return false
      },
      renderCell: (row, _idx, summaryText) => {
        const value = topology && key === 'name' ? row.display_name ?? row.name : row[key]
        const badgeVariant = cellBadgeVariant(key, value)
        return badgeVariant ? <span className={`fw-badge fw-badge-${badgeVariant}`}>{summaryText}</span> : summaryText
      },
    }
  }), [columns, estimatedWidths, topology, hasSort])

  return (
    <DataTable
      rows={rows}
      columns={tableColumns}
      rowKey={(row, rowIndex) => `${row.name ?? row.policy_id ?? rowIndex}-${rowIndex}`}
      rowHeight={wrapRows ? SOURCE_WRAPPED_ROW_HEIGHT : SOURCE_ROW_HEIGHT}
      wrapRows={wrapRows}
      resizable
      selectedRow={selected}
      onRowClick={(row) => onSelect(row)}
      rowClassName={(row) => rowSemanticClass(row, subsection)}
      sortCol={sortCol}
      sortAsc={sortAsc}
      onSort={onSort}
      emptyMessage={hasSource ? 'No rows match the current filters.' : emptySubsectionMessage(subsection)}
      ariaLabel="Source report rows"
      wrapClassName="report-table-wrap"
      tableClassName="report-table fw-table"
      resetKey={columns.join('|')}
    />
  )
}
