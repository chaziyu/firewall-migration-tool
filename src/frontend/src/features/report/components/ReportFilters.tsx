import type { ReactNode } from 'react'
import type { SourcePreviewData } from '../../source/types'
import { reportExportName } from '../../source/exportNames'
import { ObjectFilterBar } from '../objects/ObjectFilterBar'
import { downloadCsvRows, tableColumnLabel } from '../presentation/columns'
import { TabBar } from '../../../components/templates/TabBar'
import { ReportTableLayout } from '../../../components/templates/ReportTableLayout'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { ToolbarDisclosure } from '../../../components/templates/ToolbarDisclosure'
import type { Finding, SectionViewUpdate } from '../types'
import { CertificateLifecycle } from '../identity/CertificateLifecycle'
import { isPolicyDefaultSection } from '../schemas/policyColumns'
import { safeValue, asRecord } from '../reportFormatting'

interface ReportFiltersProps {
  interfaceLegend?: ReactNode
  onOpenRouteLookup?: () => void
  data: SourcePreviewData
  activeObjectSection: string
  subsectionRows: Finding[]
  filteredRows: Finding[]
  isAddressSection: boolean
  activeAddressKinds: string[]
  onSelectedKindsChange: (kinds: string[]) => void
  subtypeTabs: Array<{ id: string; label: string; count: number }>
  activeSubtype: string
  onSelectSubtype: (id: string) => void
  isSingletonGrid: boolean
  hideSingletonActions?: boolean
  unifiedInterfaces: boolean
  search: string
  onSearchChange: (value: string) => void
  searchCol: string
  columns: string[]
  allColumns: string[]
  scopes: string[]
  effectiveScope: string
  contextLabel?: string
  contextOptions?: Array<{ id: string; label: string }>
  effectiveContext?: string
  onScopeChange: (value: string) => void
  sortCol: string | null
  onUpdateView: (change: SectionViewUpdate) => void
  onClearFilters: () => void
}

export function ReportFilters({
  interfaceLegend,
  onOpenRouteLookup,
  data,
  activeObjectSection,
  subsectionRows,
  filteredRows,
  isAddressSection,
  activeAddressKinds,
  onSelectedKindsChange,
  subtypeTabs,
  activeSubtype,
  onSelectSubtype,
  isSingletonGrid,
  hideSingletonActions = false,
  unifiedInterfaces,
  search,
  onSearchChange,
  searchCol,
  columns,
  allColumns,
  scopes,
  effectiveScope,
  contextLabel,
  contextOptions,
  effectiveContext,
  onScopeChange,
  sortCol,
  onUpdateView,
  onClearFilters,
}: ReportFiltersProps) {
  const categories = isAddressSection ? <ObjectFilterBar
    rows={subsectionRows}
    selectedKinds={activeAddressKinds}
    onSelectedKindsChange={onSelectedKindsChange}
  /> : activeObjectSection === 'certificates' && subtypeTabs.length > 0 ? (
    <CertificateLifecycle options={subtypeTabs} value={activeSubtype} onChange={onSelectSubtype} />
  ) : subtypeTabs.length > 0 ? (
    <TabBar compact selectionMode="filter" ariaLabel="Object type filters"
      activeId={activeSubtype} onChange={onSelectSubtype}
      tabs={subtypeTabs.map(sub => ({ id: sub.id, label: `${sub.label} (${sub.count.toLocaleString()})` }))} />
  ) : null
  const singletonActions = isSingletonGrid ? (
    <>
      {scopes.length > 1 && (
        <label className="report-scope-filter">Scope <select aria-label="Filter settings scope" value={effectiveScope} onChange={event => onScopeChange(event.target.value)}>
          <option value="">All scopes</option>
          {scopes.map(item => <option key={item} value={item}>{item}</option>)}
        </select></label>
      )}
      <button type="button" className="secondary-button button-compact fw-csv-btn" disabled={!filteredRows.length}
        title="Export settings for the selected scope to CSV" onClick={() => {
          const rows = filteredRows.map(row => asRecord(safeValue(row)))
          const keys = [...new Set(rows.flatMap(row => Object.keys(row)))].filter(key => key !== 'Source section')
          downloadCsvRows(keys, rows, reportExportName(data.source_evidence?.source_name, data.vendor, activeObjectSection, 'csv'),
            key => tableColumnLabel(key, activeObjectSection, data.vendor), activeObjectSection)
        }}>CSV</button>
    </>
  ) : null
  const inlineSingletonActions = Boolean(isSingletonGrid && categories)
  return (
    <ReportTableLayout controlsOnly categories={categories} categoryActions={inlineSingletonActions && !hideSingletonActions ? singletonActions : undefined}>
      {isSingletonGrid && !inlineSingletonActions && !hideSingletonActions && (
        <div className="report-action-bar">
          {singletonActions}
        </div>
      )}
      {!isSingletonGrid && (
        <FilterToolbar
          query={search}
          onQueryChange={onSearchChange}
          placeholder={unifiedInterfaces ? 'Filter interfaces...' : 'Filter rows...'}
          filters={<><ToolbarDisclosure label={`Filters${effectiveScope || effectiveContext || searchCol !== '__all__' ? ` (${Number(Boolean(effectiveScope)) + Number(Boolean(effectiveContext)) + Number(searchCol !== '__all__')})` : ''}`}>
            <label>Search column
            <select aria-label="Search column scope" className="fw-table-col-select" value={searchCol} onChange={(event) => onUpdateView({ searchCol: event.target.value })}>
              <option value="__all__">All columns</option>
              {columns.map((col) => <option key={col} value={col}>{tableColumnLabel(col, activeObjectSection, data.vendor)}</option>)}
            </select></label>
            {scopes.length > 0 && <label>Scope<select aria-label="Filter report scope" value={effectiveScope} onChange={(event) => onScopeChange(event.target.value)}><option value="">All scopes</option>{scopes.map((item) => <option key={item} value={item}>{item}</option>)}</select></label>}
            {contextLabel && !!contextOptions?.length && <label>{contextLabel}<select aria-label={`Filter ${contextLabel}`} value={effectiveContext ?? ''} onChange={event => onUpdateView({ checkpointContext: event.target.value })}><option value="">All</option>{contextOptions.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}</select></label>}
            <button type="button" className="filter-clear" disabled={!search && !effectiveScope && !effectiveContext && !sortCol && searchCol === '__all__' && !activeAddressKinds.length && (activeObjectSection !== 'certificates' || activeSubtype === 'all')} onClick={() => {
              onClearFilters()
              if (activeObjectSection === 'certificates') onSelectSubtype('all')
            }}>Clear filters</button>
          </ToolbarDisclosure>{interfaceLegend}</>}
          actions={<>
            {isPolicyDefaultSection(activeObjectSection, data.vendor ?? '') && sortCol && columns.includes(sortCol) && (
              <button type="button" className="secondary-button button-compact" title="Restore configured policy order" onClick={() => onUpdateView({ sortCol: null, sortAsc: true })}>Policy order</button>
            )}
            {onOpenRouteLookup && <button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button>}
            
            <ToolbarDisclosure label={`Columns (${columns.length})`} align="end">{allColumns.map((key, index) => <label key={key}><input type="checkbox" checked={columns.includes(key)} disabled={index === 0} onChange={(event) => onUpdateView({ columns: allColumns.filter((column) => column === allColumns[0] || (column === key ? event.target.checked : columns.includes(column))) })} />{tableColumnLabel(key, activeObjectSection, data.vendor)}</label>)}<button className="filter-clear" type="button" onClick={() => onUpdateView({ columns: undefined })}>Reset columns</button></ToolbarDisclosure>
            <button
              type="button"
              className="secondary-button button-compact fw-csv-btn"
              onClick={() => downloadCsvRows(
                data.vendor === 'palo_alto' && activeObjectSection === 'interface_topology'
                  ? [...new Set([...columns, 'topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth', 'topology_relation_type', 'topology_issues', 'topology_relationships'])].filter((key) => filteredRows.some((row) => Object.hasOwn(row, key)))
                  : columns,
                filteredRows,
                reportExportName(data.source_evidence?.source_name, data.vendor, activeObjectSection || 'Report', 'csv'),
                key => tableColumnLabel(key, activeObjectSection, data.vendor),
                activeObjectSection,
              )}
              title="Export filtered rows to CSV"
            >
              CSV
            </button>

          </>}
        />
      )}
    </ReportTableLayout>
  )
}

;(ReportFilters as { __reportExpandable?: boolean }).__reportExpandable = true
