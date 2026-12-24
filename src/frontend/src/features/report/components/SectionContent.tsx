import { useState, type ReactNode } from 'react'
import { TabBar } from '../../../components/templates/TabBar'
import { TopologyDiagram } from '../relationships/NetworkDiagram'
import { RelationshipInspector } from '../relationships/RelationshipInspector'
import { isSystemRelationshipSection } from '../relationships/systemModel'
import type { SourcePreviewData, SslToIpsecResponse } from '../../source/types'
import { PolicyLookupPanel } from '../PolicyLookupPanel'
import { ReportDetails } from '../ReportDetails'
import { SdwanView } from '../SdwanView'
import { SingletonPropertyGrid } from '../SingletonPropertyGrid'
import { SourceRowsTable } from '../SourceRowsTable'
import { SslToIpsecPanel } from '../SslToIpsecPanel'
import { ValidationReport } from '../ValidationFindingsView'
import { VpnInspectorView } from '../VpnInspectorView'
import { ErrorBanner } from '../../../components/common/ErrorBanner'
import { LoadingState } from '../../../components/common/LoadingState'
import type { ReportRow } from '../reportFormatting'
import type { Finding } from '../types'
import { ReportFilters } from './ReportFilters'
import { PagedSection } from './PagedSection'

interface SectionContentProps {
  interfaceLegend?: ReactNode
  onOpenRouteLookup?: () => void
  onOpenObjectAnalysis?: () => void
  data: SourcePreviewData
  activeSection: string
  activeObjectSection: string
  sectionsData: ReportRow
  supportsDiagnosticTools: boolean
  supportsJuniperRouteLookup: boolean
  supportsSecurityAudit: boolean
  matchingSslToIpsecData: SslToIpsecResponse | null
  onSslToIpsecLoaded: (vdomKey: string, res: SslToIpsecResponse) => void
  pagedSection?: boolean
  onOpenFullSection?: () => void
  awaitingSection: boolean
  activeSectionError: Finding[] | string | undefined
  onRetrySection: () => void
  setSourceSection: (value: string, section?: string) => void
  scopes: string[]
  effectiveScope: string
  contextLabel?: string
  contextOptions?: Array<{ id: string; label: string }>
  effectiveContext?: string
  scope: string
  onScopeChange: (value: string) => void
  subsectionRows: Finding[]
  filteredRows: Finding[]
  isAddressSection: boolean
  activeAddressKinds: string[]
  onSelectedKindsChange: (kinds: string[]) => void
  onReturn?: () => void
  onNavigateObject: (objectId: string, section: string) => void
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
  sortCol: string | null
  sortAsc: boolean
  onSort: (col: string) => void
  onUpdateView: (change: Partial<import('../types').SectionViewState>) => void
  onClearFilters: () => void
  collapsedTopologyIds: Set<string>
  onToggleTopology: (id: string) => void
  currentSelected: Finding | null
  selectedIndex: number
  selectedGroupTarget: { name: string; vdom: string; rows: Array<{ name: string; vdom: string }> } | null
  onNavigateUserGroup: (name: string, vdom: string) => void
  onSelectRow: (row: Finding | null) => void
  onClearSelection: () => void
}

export function SectionContent({
  interfaceLegend,
  onOpenRouteLookup,
  onOpenObjectAnalysis,
  data,
  activeSection,
  activeObjectSection,
  sectionsData,
  supportsDiagnosticTools,
  supportsSecurityAudit,
  matchingSslToIpsecData,
  onSslToIpsecLoaded,
  pagedSection,
  onOpenFullSection,
  awaitingSection,
  activeSectionError,
  onRetrySection,
  setSourceSection,
  scopes,
  effectiveScope,
  contextLabel,
  contextOptions,
  effectiveContext,
  scope,
  onScopeChange,
  subsectionRows,
  filteredRows,
  isAddressSection,
  activeAddressKinds,
  onSelectedKindsChange,
  onReturn,
  onNavigateObject,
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
  sortCol,
  sortAsc,
  onSort,
  onUpdateView,
  onClearFilters,
  collapsedTopologyIds,
  onToggleTopology,
  currentSelected,
  selectedIndex,
  selectedGroupTarget,
  onNavigateUserGroup,
  onSelectRow,
  onClearSelection,
}: SectionContentProps) {
  const emsInventory = data.summary?.fctems_inventory as { empty_slots?: number } | undefined
  const emptyEmsSlots = data.vendor === 'fortigate' && activeObjectSection === 'fctems' && typeof emsInventory?.empty_slots === 'number' ? emsInventory.empty_slots : 0
  const [topologyView, setTopologyView] = useState<'table' | 'diagram'>('table')
  const topologySupported = activeObjectSection === 'interface_topology' && (data.vendor === 'fortigate' || data.vendor === 'palo_alto')
  const diagram = topologySupported && topologyView === 'diagram'
  const viewControl = topologySupported ? <TabBar variant="segmented" selectionMode="filter" ariaLabel="Topology view" activeId={topologyView} onChange={id => { onClearSelection(); setTopologyView(id === 'diagram' ? 'diagram' : 'table') }} tabs={[{ id: 'table', label: 'Table', icon: 'table' }, { id: 'diagram', label: 'Diagram', icon: 'diagram' }]} /> : undefined
  if (!activeObjectSection) return <div className="report-filter-stack"><p className="report-empty">No reported configuration records in this section.</p>{onOpenRouteLookup && <button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button>}{onOpenObjectAnalysis && <button type="button" className="secondary-button button-compact" onClick={onOpenObjectAnalysis}>Object Analysis</button>}</div>
  return (
    <div key={`${activeSection}:${activeObjectSection}`} className="fw-panel-enter" role="tabpanel" id={`subsection-panel-${encodeURIComponent(activeObjectSection)}`} aria-labelledby={`subsection-tab-${encodeURIComponent(activeObjectSection)}`}>
      {activeObjectSection === 'config_warnings' ? (
        <ValidationReport data={data} reportScope={scope} onReportScope={onScopeChange} active />
      ) : activeObjectSection === 'policy_lookup' && supportsDiagnosticTools && data.source_evidence ? (
        <PolicyLookupPanel
          vendor={data.vendor ?? ''}
          sourceEvidence={data.source_evidence}
          sections={sectionsData}
        />
       ) : activeObjectSection === 'ssl_to_ipsec' && supportsSecurityAudit && data.vendor === 'fortigate' && data.source_evidence ? (
        <SslToIpsecPanel
          vendor={data.vendor ?? ''}
          sourceEvidence={data.source_evidence}
          initialData={matchingSslToIpsecData}
          onLoaded={onSslToIpsecLoaded}
        />
      ) : activeObjectSection === 'sdwan' && data.vendor === 'fortigate' ? (
        <SdwanView key={data.source_digest} rows={subsectionRows} scope={effectiveScope} scopes={scopes} onScopeChange={onScopeChange}
          onOpenRouteLookup={onOpenRouteLookup} sourceEvidence={data.source_evidence} onNavigateObject={onNavigateObject} />
      ) : pagedSection ? (
        <PagedSection key={String(data.source_digest) + ':' + activeObjectSection}
          data={data} section={activeObjectSection} onOpenFull={onOpenFullSection}
          onNavigateObject={onNavigateObject} onOpenObjectAnalysis={onOpenObjectAnalysis} />
      ) : awaitingSection ? (
        <>
        {onOpenRouteLookup && <div className="report-toolbar"><button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button></div>}
        {onOpenObjectAnalysis && <div className="report-toolbar"><button type="button" className="secondary-button button-compact" onClick={onOpenObjectAnalysis}>Object Analysis</button></div>}
        {typeof activeSectionError === 'string' ? (
          <>
            <ErrorBanner message={activeSectionError} />
            <button type="button" className="secondary-button" onClick={onRetrySection}>Retry</button>
          </>
        ) : <LoadingState label="Loading report rows…" />}
        </>
      ) : <>
        {activeObjectSection === 'ssl_vpn_settings' && supportsSecurityAudit && data.vendor === 'fortigate' && (
          <div className="fw-ssl-ipsec-callout" role="note">
            <span>SSL VPN configuration only; live sessions and reachability are not verified.</span>
            <button
              type="button"
              className="secondary-button button-compact"
              onClick={() => setSourceSection('ssl_to_ipsec')}
            >
              Open SSL-to-IPSec Assistant →
            </button>
          </div>
        )}
        {!diagram && <ReportFilters
          interfaceLegend={interfaceLegend}
          viewControl={viewControl}
          onOpenRouteLookup={onOpenRouteLookup}
          onOpenObjectAnalysis={onOpenObjectAnalysis}
          data={data}
          activeObjectSection={activeObjectSection}
          subsectionRows={subsectionRows}
          filteredRows={filteredRows}
          isAddressSection={isAddressSection}
          activeAddressKinds={activeAddressKinds}
          onSelectedKindsChange={onSelectedKindsChange}
          subtypeTabs={subtypeTabs}
          activeSubtype={activeSubtype}
          onSelectSubtype={onSelectSubtype}
          isSingletonGrid={isSingletonGrid}
          unifiedInterfaces={unifiedInterfaces}
          search={search}
          onSearchChange={onSearchChange}
          searchCol={searchCol}
          columns={columns}
          allColumns={allColumns}
          scopes={scopes}
          effectiveScope={effectiveScope}
          contextLabel={contextLabel}
          contextOptions={contextOptions}
          effectiveContext={effectiveContext}
          onScopeChange={onScopeChange}
          sortCol={sortCol}
          onUpdateView={onUpdateView}
          onClearFilters={onClearFilters}
        />}
        {diagram ? <>
          <TopologyDiagram key={data.source_digest} rows={subsectionRows} scope={effectiveScope} scopes={scopes} onScopeChange={onScopeChange} onOpen={onSelectRow} viewControl={viewControl} interfaceLegend={interfaceLegend} onOpenRouteLookup={onOpenRouteLookup} />
          {currentSelected && <ReportDetails sourceEvidence={data.source_evidence} row={currentSelected} subsection={activeObjectSection} vendor={data.vendor} onNavigateObject={onNavigateObject} onClose={onClearSelection} />}
        </> : activeObjectSection === 'vpn_inspector' ? (
          <VpnInspectorView rows={filteredRows} vendor={data.vendor} />
        ) : isSingletonGrid ? (
          <>
            {(filteredRows.length ? filteredRows : []).map((row, index) => (
              <div key={String(row.object_id ?? '') + ':' + index} className="fw-singleton-grid-wrap">
                {filteredRows.length > 1 && <h3 className="fw-singleton-title">{String(row.scope ?? row.vdom ?? 'Unreported scope')}</h3>}
                <SingletonPropertyGrid row={row} subsection={activeObjectSection} vendor={data.vendor} />
              </div>
            ))}
            {!filteredRows.length && <p className="report-empty">No reported settings match the selected scope.</p>}
            {filteredRows.length === 1 && (data.vendor === 'fortigate' || data.vendor === 'palo_alto') && isSystemRelationshipSection(data.vendor, activeObjectSection) &&
              <RelationshipInspector key={String(data.source_digest ?? '') + ':' + activeObjectSection + ':' + String(filteredRows[0].object_id ?? '')}
                vendor={data.vendor} section={activeObjectSection} row={filteredRows[0]} sourceEvidence={data.source_evidence} navigate={onNavigateObject} />}
          </>
        ) : (
          <div className={`validation-workspace report-inventory report-inventory-fill${currentSelected ? ' has-details' : ''}${unifiedInterfaces ? ' report-topology-view' : ''}`}>
            <SourceRowsTable
              rows={filteredRows}
              columns={columns}
              selected={currentSelected}
              hasSource={subsectionRows.length > 0}
              totalCount={subsectionRows.length}
              emptyMessage={emptyEmsSlots > 0 ? `No FortiClient EMS connector settings reported. ${emptyEmsSlots} empty slot(s) retained in Diagnostics & Coverage / Source Inventory.` : undefined}
              topology={activeObjectSection === 'interface_topology'}
              subsection={activeObjectSection}
              sortCol={sortCol}
              sortAsc={sortAsc}
              onSort={onSort}
              collapsedTopologyIds={collapsedTopologyIds}
              onToggleTopology={onToggleTopology}
              onSelect={onSelectRow}
            />
            {currentSelected && <ReportDetails
              sourceEvidence={data.source_evidence}
              row={currentSelected}
              subsection={activeObjectSection}
              vendor={data.vendor}
              target={selectedGroupTarget ? { label: 'User group', rows: selectedGroupTarget.rows } : undefined}
              onNavigate={selectedGroupTarget ? () => onNavigateUserGroup(selectedGroupTarget.name, selectedGroupTarget.vdom) : undefined}
              onReturn={onReturn}
              onNavigateObject={onNavigateObject}
              onClose={onClearSelection}
              previous={selectedIndex > 0 ? () => onSelectRow(filteredRows[selectedIndex - 1]) : undefined}
              next={selectedIndex >= 0 && selectedIndex < filteredRows.length - 1 ? () => onSelectRow(filteredRows[selectedIndex + 1]) : undefined}
            />}
          </div>
        )}
      </>}
    </div>
  )
}

;(SectionContent as { __reportExpandable?: boolean }).__reportExpandable = true
