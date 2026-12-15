import type { SourcePreviewData } from '../../source/types'
import { ObjectFilterBar } from '../objects/ObjectFilterBar'
import { downloadCsvRows, fieldLabel } from '../presentation/columns'
import { asRecord } from '../reportFormatting'
import { tabKeyboard } from '../../../components/common/tabKeyboard'
import type { Finding, SectionViewState } from '../types'
import { CertificateLifecycle } from '../identity/CertificateLifecycle'

interface ReportFiltersProps {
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
  unifiedInterfaces: boolean
  search: string
  onSearchChange: (value: string) => void
  searchCol: string
  columns: string[]
  allColumns: string[]
  scopes: string[]
  effectiveScope: string
  onScopeChange: (value: string) => void
  sortCol: string | null
  onUpdateView: (change: Partial<SectionViewState>) => void
  onClearFilters: () => void
  topologyParentsCount: number
  allTopologyCollapsed: boolean
  onToggleAllTopology: () => void
  wrapRows: boolean
  onToggleWrapRows: () => void
}

export function ReportFilters({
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
  unifiedInterfaces,
  search,
  onSearchChange,
  searchCol,
  columns,
  allColumns,
  scopes,
  effectiveScope,
  onScopeChange,
  sortCol,
  onUpdateView,
  onClearFilters,
  topologyParentsCount,
  allTopologyCollapsed,
  onToggleAllTopology,
  wrapRows,
  onToggleWrapRows,
}: ReportFiltersProps) {
  const summary = asRecord(data.summary)
  const deferred = data.deferred_sections

  return (
    <>
      {isAddressSection && <ObjectFilterBar
        rows={subsectionRows}
        selectedKinds={activeAddressKinds}
        onSelectedKindsChange={onSelectedKindsChange}
        totalCount={Number(asRecord(summary.address_inventory).total ?? (subsectionRows.length + (deferred?.[activeObjectSection] ?? 0)))}
      />}
      {activeObjectSection === 'certificates' && subtypeTabs.length > 0 && (
        <CertificateLifecycle options={subtypeTabs} value={activeSubtype} onChange={onSelectSubtype} />
      )}
      {!isAddressSection && activeObjectSection !== 'certificates' && subtypeTabs.length > 0 && (
        <nav className="fw-subtablist" role="tablist" aria-label="Object type filters" onKeyDown={tabKeyboard}>
          {subtypeTabs.map((sub) => (
            <button
              key={sub.id}
              type="button"
              role="tab"
              aria-selected={activeSubtype === sub.id}
              className={`fw-subtab-btn${activeSubtype === sub.id ? ' active' : ''}`}
              onClick={() => onSelectSubtype(sub.id)}
            >
              {sub.label} ({sub.count.toLocaleString()})
            </button>
          ))}
        </nav>
      )}
      {!isSingletonGrid && (
        <div className="report-toolbar fw-table-toolbar">
          <label className="report-search-control"><span className="visually-hidden">Search report rows</span><input type="search" value={search} placeholder={unifiedInterfaces ? 'Filter topology rows...' : 'Filter rows...'} onChange={(event) => onSearchChange(event.target.value)} /></label>
          <div className="report-filter-controls">
            <select aria-label="Search column scope" className="fw-table-col-select" value={searchCol} onChange={(event) => onUpdateView({ searchCol: event.target.value })}>
              <option value="__all__">All columns</option>
              {columns.map((col) => <option key={col} value={col}>{fieldLabel(col)}</option>)}
            </select>
            {scopes.length > 0 && <select aria-label="Filter report scope" value={effectiveScope} onChange={(event) => onScopeChange(event.target.value)}><option value="">All scopes</option>{scopes.map((item) => <option key={item} value={item}>{item}</option>)}</select>}
            <button type="button" className="filter-clear" disabled={!search && !effectiveScope && !sortCol && searchCol === '__all__' && !activeAddressKinds.length && (activeObjectSection !== 'certificates' || activeSubtype === 'all')} onClick={() => {
              onClearFilters()
              if (activeObjectSection === 'certificates') onSelectSubtype('all')
            }}>Clear filters</button>
          </div>
          <div className="fw-table-toolbar-right">
            {unifiedInterfaces && topologyParentsCount > 0 && <button type="button" className="secondary-button button-compact" onClick={onToggleAllTopology}>{allTopologyCollapsed ? 'Expand All' : 'Collapse All'}</button>}
            <button
              type="button"
              className={`secondary-button button-compact fw-wrap-toggle${wrapRows ? ' active' : ''}`}
              aria-pressed={wrapRows}
              onClick={onToggleWrapRows}
              title="Toggle multi-line wrapping for long cell values"
            >
              Wrap
            </button>
            <button
              type="button"
              className="secondary-button button-compact fw-csv-btn"
              onClick={() => downloadCsvRows(
                data.vendor === 'palo_alto' && activeObjectSection === 'interface_topology'
                  ? [...new Set([...columns, 'topology_id', 'topology_parent_id', 'topology_child_count', 'topology_depth', 'topology_relation_type', 'topology_issues', 'topology_relationships'])].filter((key) => filteredRows.some((row) => Object.hasOwn(row, key)))
                  : columns,
                filteredRows,
                `${data.vendor || 'firewall'}_${activeObjectSection || 'report'}.csv`,
              )}
              title="Export filtered rows to CSV"
            >
              ⬇ CSV
            </button>
            <details className="report-column-selector"><summary>Columns ({columns.length})</summary><div>{allColumns.map((key, index) => <label key={key}><input type="checkbox" checked={columns.includes(key)} disabled={index === 0} onChange={(event) => onUpdateView({ columns: allColumns.filter((column) => column === allColumns[0] || (column === key ? event.target.checked : columns.includes(column))) })} />{fieldLabel(key)}</label>)}<button className="filter-clear" type="button" onClick={() => onUpdateView({ columns: undefined })}>Reset columns</button></div></details>
          </div>
        </div>
      )}
    </>
  )
}

;(ReportFilters as { __reportExpandable?: boolean }).__reportExpandable = true
