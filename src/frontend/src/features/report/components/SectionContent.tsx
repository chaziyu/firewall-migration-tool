import type { ReactNode } from 'react'
import { RelationshipInspector } from '../relationships/RelationshipInspector'
import { isSystemRelationshipSection } from '../relationships/systemModel'
import type { SourcePreviewData, SslToIpsecResponse } from '../../source/types'
import { PolicyLookupPanel } from '../PolicyLookupPanel'
import { ReportDetails } from '../ReportDetails'
import { SdwanView } from '../SdwanView'
import { SingletonPropertyGrid } from '../SingletonPropertyGrid'
import { FmcSystemSettingsView } from '../FmcSystemSettingsView'
import { fmcSettingsTabId, type SettingsTab } from '../fmcSettingsPresentation'
import { SourceRowsTable } from '../SourceRowsTable'
import { SslToIpsecPanel } from '../SslToIpsecPanel'
import { ValidationReport } from '../ValidationFindingsView'
import { VpnInspectorView } from '../VpnInspectorView'
import { ErrorBanner } from '../../../components/common/ErrorBanner'
import { LoadingState } from '../../../components/common/LoadingState'
import type { ReportRow } from '../reportFormatting'
import type { Finding } from '../types'
import { ReportTableLayout } from '../../../components/templates/ReportTableLayout'
import { ReportFilters } from './ReportFilters'

interface SectionContentProps {
  interfaceLegend?: ReactNode
  onOpenRouteLookup?: () => void
  data: SourcePreviewData
  activeSection: string
  activeObjectSection: string
  fmcSettingsTab?: SettingsTab
  sectionsData: ReportRow
  supportsDiagnosticTools: boolean
  supportsJuniperRouteLookup: boolean
  supportsSecurityAudit: boolean
  matchingSslToIpsecData: SslToIpsecResponse | null
  onSslToIpsecLoaded: (vdomKey: string, res: SslToIpsecResponse) => void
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
  hideSingletonActions?: boolean
  secondaryActionsHost?: HTMLElement | null
  unifiedInterfaces: boolean
  search: string
  onSearchChange: (value: string) => void
  searchCol: string
  columns: string[]
  allColumns: string[]
  sortCol: string | null
  sortAsc: boolean
  onSort: (col: string) => void
  onUpdateView: (change: import('../types').SectionViewUpdate) => void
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
  data,
  activeSection,
  activeObjectSection,
  fmcSettingsTab,
  sectionsData,
  supportsDiagnosticTools,
  supportsSecurityAudit,
  matchingSslToIpsecData,
  onSslToIpsecLoaded,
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
  hideSingletonActions = false,
  secondaryActionsHost = null,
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
  const fmcTopology = data.source_evidence?.format === 'fmc-backup-session-v1' && activeObjectSection === 'interface_topology'
  const parentReferences = fmcTopology ? subsectionRows.filter(row => row.object_family === 'interface-reference').length : 0
  const fmcSourcePortsUnverified = data.source_evidence?.format === 'fmc-backup-session-v1' && activeObjectSection === 'policies'
    ? subsectionRows.filter(row => row.selector_coverage === 'Source ports unverified').length : 0
  if (!activeObjectSection) return <ReportTableLayout controlsOnly><p className="report-empty">No reported configuration records in this section.</p>{onOpenRouteLookup && <button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button>}</ReportTableLayout>
  const panelSection = activeObjectSection === 'fmc_system_configuration' && fmcSettingsTab ? fmcSettingsTabId(fmcSettingsTab) : activeObjectSection
  return (
    <div key={`${activeSection}:${panelSection}`} className="fw-panel-enter" role="tabpanel" id={`subsection-panel-${encodeURIComponent(panelSection)}`} aria-labelledby={`subsection-tab-${encodeURIComponent(panelSection)}`}>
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
      ) : awaitingSection ? (
        <>
        {onOpenRouteLookup && <div className="report-action-bar"><button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button></div>}
        {typeof activeSectionError === 'string' ? (
          <>
            <ErrorBanner message={activeSectionError} />
            <button type="button" className="secondary-button" onClick={onRetrySection}>Retry</button>
          </>
        ) : <LoadingState label="Loading report rows…" />}
        </>
      ) : <>
        {fmcTopology && parentReferences > 0 && <p className="inspector-caption" role="note">
          {subsectionRows.length - parentReferences} reported interface rows · {parentReferences} parent references shown for context
        </p>}
        {fmcSourcePortsUnverified > 0 && <p className="inspector-caption" role="note">
          Source ports were not reported for {fmcSourcePortsUnverified} of {subsectionRows.length} archived rules.
        </p>}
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
        {activeObjectSection !== 'fmc_system_configuration' && <ReportFilters
          interfaceLegend={interfaceLegend}
          onOpenRouteLookup={onOpenRouteLookup}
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
          hideSingletonActions={hideSingletonActions}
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
        {activeObjectSection === 'fmc_system_configuration' ? (
          <FmcSystemSettingsView key={data.source_digest ?? data.evidence_id ?? 'archive'} rows={subsectionRows}
            archiveName={data.source_evidence?.source_name} tab={fmcSettingsTab} actionsHost={secondaryActionsHost} />
        ) : activeObjectSection === 'vpn_inspector' ? (
          <VpnInspectorView rows={filteredRows} vendor={data.vendor} />
        ) : isSingletonGrid ? (
          <div className="fw-singleton-grid-wrap">
            {filteredRows.map((row, index) => (
              <div key={String(row.object_id ?? '') + ':' + index} className="fw-singleton-grid-wrap">
                {filteredRows.length > 1 && <h3 className="fw-singleton-title">{String(row.scope ?? row.vdom ?? 'Unreported scope')}</h3>}
                <SingletonPropertyGrid row={row} subsection={activeObjectSection} vendor={data.vendor} />
              </div>
            ))}
            {!filteredRows.length && <p className="report-empty">No reported settings match the selected scope.</p>}
            {filteredRows.length === 1 && (data.vendor === 'fortigate' || data.vendor === 'palo_alto') && isSystemRelationshipSection(data.vendor, activeObjectSection) &&
              <RelationshipInspector key={String(data.source_digest ?? '') + ':' + activeObjectSection + ':' + String(filteredRows[0].object_id ?? '')}
                vendor={data.vendor} section={activeObjectSection} row={filteredRows[0]} sourceEvidence={data.source_evidence} navigate={onNavigateObject} />}
          </div>
        ) : (
          <div className={`validation-workspace report-inventory report-inventory-fill${currentSelected ? ' has-details' : ''}${unifiedInterfaces ? ' report-topology-view' : ''}`}>
            <SourceRowsTable vendor={data.vendor}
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
