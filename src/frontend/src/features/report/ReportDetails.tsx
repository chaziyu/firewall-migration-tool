import { useId, useMemo, useRef, useState } from 'react'
import { Button } from '../../components/common/Button'
import { PropertyTable } from '../../components/common/PropertyTable'
import { TabBar } from '../../components/templates/TabBar'
import { SecurityProfileDetails, SecurityProfileReferences } from './securityProfiles/SecurityProfileDetails'
import { useInspectorDialog } from '../../components/common/useInspectorDialog'
import drawerStyles from '../../components/common/InspectorDrawer.module.css'
import { detailGroups, fieldLabel } from './presentation/columns'
import { compactValue, inventoryCellTone, inventoryDisplayText, isMonoColumn, safeValue, type ReportRow } from './reportFormatting'
import './ReportDetails.css'
import { AddressGroupExplorer } from './objects/AddressGroupExplorer'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { ObjectAnalysisDetails } from './objects/analysis/ObjectAnalysisDetails'
import { ObjectReferences } from './objects/ObjectReferences'
import { IdentityReferences } from './identity/IdentityReferences'
import { RelationshipInspector } from './relationships/RelationshipInspector'
import { supportsPolicyRelationships } from './relationships/policyModel'
import { RelationshipViewer } from './relationships/RelationshipViewer'
import { checkpointVpnRelationships } from './relationships/model'

function ReportValue({ value, fieldKey = '', subsection = '', vendor = '' }: { value: unknown; fieldKey?: string; subsection?: string; vendor?: string }) {
  if (Array.isArray(value) && value.length && value.every((item) => item === null || typeof item !== 'object')) {
    const visible = value.slice(0, 5)
    const remaining = value.slice(5)
    const renderItems = (items: unknown[], offset: number) => <ul className="report-value-list">{items.map((item, index) => <li key={offset + index} className={isMonoColumn(fieldKey) ? 'fw-cell-mono' : undefined}>{compactValue(item)}</li>)}</ul>
    return <div className="report-value-collection">{renderItems(visible, 0)}{remaining.length > 0 && <details className="report-value-list-more"><summary>Show {remaining.length} more {remaining.length === 1 ? 'value' : 'values'}</summary>{renderItems(remaining, 5)}</details>}</div>
  }
  if (Array.isArray(value) && value.length && value.every((item) => item !== null && typeof item === 'object')) {
    return <div className="report-nested-records">{value.map((item, index) => {
      const record = item as Record<string, unknown>
      const name = record.object_name ?? record.name ?? record.policy_name ?? record.display_name
      const label = typeof name === 'string' && name.trim() ? name : `Entry ${index + 1}`
      if (fieldKey === 'configured_permissions') return <div className="report-permission-row" key={index}>
        <span>{compactValue(record.area)}{record.channel ? ` · ${record.channel}` : ''}</span>
        <span>{compactValue(record.configured_access)}</span>
      </div>
      return <details key={index}><summary>{label}</summary><dl className="finding-nested">{Object.entries(record).map(([key, nested]) => <div key={key}><dt>{fieldLabel(key, subsection, vendor)}</dt><dd><ReportValue value={nested} fieldKey={key} subsection={subsection} vendor={vendor} /></dd></div>)}</dl></details>
    })}</div>
  }
  if (value !== null && typeof value === 'object' && Object.keys(value).length) {
    return <details className="report-nested ui-collapsible"><summary className="ui-collapsible-summary"><span>{compactValue(value)}</span></summary><dl className="finding-nested">{Object.entries(value).map(([key, item]) => <div key={key}><dt>{Array.isArray(value) ? `Entry ${Number(key) + 1}` : fieldLabel(key, subsection, vendor)}</dt><dd><ReportValue value={item} fieldKey={key} subsection={subsection} vendor={vendor} /></dd></div>)}</dl></details>
  }
  const tone = inventoryCellTone(fieldKey, value, subsection)
  const displayed = inventoryDisplayText(fieldKey, value, subsection, compactValue(value))
  if (tone) return <span className={`report-detail-value inventory-tone-${tone}`}>{displayed}</span>
  const prose = typeof value === 'string' && (value.includes('\n') || /comment|description|message|notes?|remark|banner|script|command/i.test(fieldKey))
  return <span className={`report-detail-value${isMonoColumn(fieldKey) ? ' fw-cell-mono' : ''}${prose ? ' report-prose' : ''}`}>{displayed}</span>
}

type FieldGroups = ReturnType<typeof detailGroups>
function renderFieldSections(groups: FieldGroups, subsection: string, vendor: string) {
  return <>{groups.map(group => <section className="report-detail-group inspector-flat-section" key={group.title}>
    <h4>{group.title}</h4>
    <PropertyTable columns="single" items={group.fields.map(([key, value]) => ({
      key,
      label: fieldLabel(key, subsection, vendor),
      value: <ReportValue value={value} fieldKey={key} subsection={subsection} vendor={vendor} />,
    }))} />
  </section>)}</>
}

function AllFields({ groups, primaryKeys, subsection = '', vendor = '' }: { groups: FieldGroups; primaryKeys?: ReadonlySet<string>; subsection?: string; vendor?: string }) {
  const [query, setQuery] = useState('')
  const [showEmpty, setShowEmpty] = useState(false)
  const [page, setPage] = useState(0)
  const [source, setSource] = useState(false)
  const matches = useMemo(() => {
    const q = query.trim().toLowerCase()
    const primary = new Map(groups.flatMap(g => g.fields).filter(([key]) => primaryKeys?.has(key)))
    return groups.flatMap(group => group.title === 'Empty / not reported fields' && !showEmpty ? [] : [{
      title: group.title, fields: group.fields.flatMap(([key, value]): Array<[string, unknown]> => {
        if (q) return [key, fieldLabel(key, subsection, vendor), JSON.stringify(value) ?? ''].some(text => text.toLowerCase().includes(q)) ? [[key, value]] : []
        if (primaryKeys?.has(key)) return []
        if (key === 'additional_settings' && value && typeof value === 'object' && !Array.isArray(value)) {
          const remaining = Object.fromEntries(Object.entries(value).filter(([k, v]) => !primary.has(k) || JSON.stringify(primary.get(k)) !== JSON.stringify(v)))
          return Object.keys(remaining).length ? [[key, remaining]] : []
        }
        return [[key, value]]
      }),
    }]).filter(group => group.fields.length)
  }, [groups, primaryKeys, query, showEmpty, subsection, vendor])
  const count = matches.reduce((n, group) => n + group.fields.length, 0)
  const size = 40
  const offset = Math.min(page * size, Math.max(0, Math.floor((count - 1) / size) * size))
  const visible = matches.reduce<{ rows: typeof matches; start: number }>((acc, group) => {
    const from = acc.start
    const fields = group.fields.slice(Math.max(0, offset - from), Math.max(0, offset + size - from))
    if (fields.length) acc.rows.push({ ...group, fields })
    acc.start = from + group.fields.length
    return acc
  }, { rows: [], start: 0 }).rows
  return <section aria-label="All reported configuration fields" className="inspector-fields">
    <div className="inspector-field-tools">
      <input type="search" aria-label="Find configuration field" placeholder="Find field or value…" value={query} onChange={e => { setQuery(e.target.value); setPage(0) }} />
      <label><input type="checkbox" checked={showEmpty} onChange={e => { setShowEmpty(e.target.checked); setPage(0) }} /> Show empty fields</label>
      <button type="button" className="text-button" aria-pressed={source} onClick={() => setSource(v => !v)}>{source ? 'View fields' : 'View report JSON'}</button>
    </div>
    <p className="inspector-caption" role="status">{source ? 'Sanitized report JSON' : `${count.toLocaleString()} ${query.trim() ? 'matching' : primaryKeys ? 'additional' : 'reported'} fields · Sanitized report data`}</p>
    {source ? <pre className="inspector-source">{JSON.stringify(Object.fromEntries(groups.flatMap(g => g.fields)), null, 2)}</pre> : !count ? <p>No matching fields.</p> : renderFieldSections(visible, subsection, vendor)}
    {!source && count > size && <div className="inspector-field-tools"><button type="button" className="secondary-button button-compact" disabled={!offset} onClick={() => setPage(offset / size - 1)}>Previous</button><span>{offset + 1}–{Math.min(offset + size, count)} of {count}</span><button type="button" className="secondary-button button-compact" disabled={offset + size >= count} onClick={() => setPage(offset / size + 1)}>Next</button></div>}
  </section>
}

export function ReportDetails({ sourceEvidence, row, subsection = '', vendor = '', finding = false, target, onNavigate, onNavigateObject, onReturn, onClose, previous, next }: {
  sourceEvidence?: SourceEvidence | null
  row: ReportRow; subsection?: string; vendor?: string; finding?: boolean
  target?: { label: string; rows: unknown[] } | null
  onNavigate?: () => void; onClose: () => void; previous?: () => void; next?: () => void
  onReturn?: () => void
  onNavigateObject?: (objectId: string, section: string) => void
}) {
  const { mobile, resizing, dialogProps, resizeHandleProps } = useInspectorDialog({
    onClose,
    resetKey: row,
    contentSelector: '.finding-inspector-content',
    defaultWidth: 480,
  })
  const scope = row.scope ?? row.vdom
  const identityKey = [...(subsection === 'fsso_groups' ? ['directory_group_name'] : []), 'object_name', 'name', 'serial_number', 'user_id', 'policy_name', 'display_name', 'policy_id', 'route_id'].find((key) => row[key] != null && row[key] !== '')
  const identity = identityKey ? row[identityKey] : undefined
  const displayIdentity = identity == null ? 'Details' : String(identity)
  const displayTitle = `${displayIdentity}${scope == null ? '' : ` · ${String(scope)}`}`
  const title = `${finding ? 'Finding' : fieldLabel(subsection) || 'Object'}: ${displayTitle}`
  const profile = !finding && Array.isArray(row.referencing_policies)
  const groups = useMemo(() => detailGroups(row, subsection, vendor), [row, subsection, vendor])
  const supportedVendor = vendor === 'fortigate' || vendor === 'palo_alto'
  const genericRelationships = !finding && supportedVendor && supportsPolicyRelationships(vendor, subsection) &&
    !(subsection === 'interface_topology' && row.object_family != null && row.object_family !== 'interface')
  const supportsAddressAnalysis = supportedVendor || vendor === 'checkpoint'
  const addressAnalysis = !finding && subsection === 'addresses' && supportsAddressAnalysis && typeof row.object_id === 'string' && !!sourceEvidence && !!onNavigateObject
  const identityRelationships = !finding && Boolean(row.identity_reference_coverage) && typeof row.object_id === 'string' && supportedVendor
  const profileRelationships = !finding && ['profile_dependencies', 'referencing_policies', 'referencing_profile_groups'].some(k => Array.isArray(row[k]))
  const checkpointVpn = vendor === 'checkpoint' && subsection === 'checkpoint_vpn_inspector'
  const checkpointReferences = vendor === 'checkpoint' && Array.isArray(row.incoming_references) && !checkpointVpn
  const fmcReferences = !finding && vendor === 'cisco_ftd' && sourceEvidence?.format === 'fmc-backup-session-v1' &&
    (Array.isArray(row.referenced_by) || ['intrusion_policies', 'network_analysis_policies', 'variable_sets', 'file_policies', 'dns_policies', 'decryption_policies'].includes(subsection))
  const hasRelationships = !finding && (fmcReferences || checkpointVpn || checkpointReferences || genericRelationships || addressAnalysis || identityRelationships || profileRelationships || subsection === 'address_groups' || (subsection === 'addresses' && Array.isArray(row.incoming_references)))
  const [requestedTab, setTab] = useState('details')
  const [expanded, setExpanded] = useState(false)
  const tabId = useId()
  const scrollRef = useRef<HTMLDivElement>(null)
  const count = profileRelationships ? row.policy_references ?? row.rule_references : identityRelationships ? row.identity_reference_count : undefined
  const tabs = [{ id: 'details', label: 'Details' },
    ...(hasRelationships ? [{ id: 'relationships', label: 'References', count: typeof count === 'number' && count > 0 ? count : undefined }] : []),
    ...(addressAnalysis ? [{ id: 'analysis', label: 'Related Addresses' }] : []),
    ]
    .map(tab => ({ ...tab, domId: tabId + '-' + tab.id, ariaControls: tabId + '-panel-' + tab.id }))
  const activeTab = tabs.some(t => t.id === requestedTab) ? requestedTab : 'details'
  const changeTab = (id: string) => { setTab(id); if (scrollRef.current) scrollRef.current.scrollTop = 0 }
  const interfaceRecord = subsection === 'interfaces' || subsection === 'interface_topology'
  const same = (a: unknown, b: unknown) => a != null && b != null && JSON.stringify(a) === JSON.stringify(b)
  const self = (value: unknown) => same(value, identity) || (Array.isArray(value) && value.length === 1 && same(value[0], identity))
  const mainGroups = groups.filter(g => !['Advanced Configuration', 'Additional fields', 'Empty / not reported fields'].includes(g.title))
    .map(g => ({ ...g, fields: g.fields.filter(([key, value]) => {
      if (key === identityKey || ['scope', 'vdom', 'Source section', 'source_section'].includes(key)) return false
      if (interfaceRecord && (
        (key === 'display_name' && typeof value === 'string' && value.replace(/^[◆◇●○▸▾]+\s*/, '').trim() === String(identity)) ||
        (key === 'type' && same(value, row.kind)) ||
        (['aggregate', 'topology_path'].includes(key) && self(value)) ||
        (key === 'physical_interfaces' && (same(value, row.parent) || (Array.isArray(value) && value.length === 1 && same(value[0], row.parent))))
      )) return false
      return true
    }) })).filter(g => g.fields.length)
  const primaryKeys = new Set(mainGroups.flatMap(g => g.fields.map(([key]) => key)))
  const key = String(row.object_id ?? row.topology_id ?? displayIdentity) + ':' + String(scope ?? '') + ':' + subsection
  return <dialog {...dialogProps} style={expanded && !mobile ? { width: 'min(960px, calc(100vw - 36px))' } : dialogProps.style} className={`report-details fw-inspector-drawer${mobile ? ' report-details-mobile' : ''}${resizing ? ` ${drawerStyles.resizing}` : ''}`} aria-label={title}>
    {resizeHandleProps && !expanded && <button {...resizeHandleProps} className={drawerStyles.resizeHandle} />}
    <div className="finding-inspector-header">
      <div className="fw-inspector-eyebrow">{finding ? 'Validation Inspector' : fieldLabel(subsection) || 'Object Inspector'}</div>
      <div className="fw-drawer-header-actions">
        {!finding && (
          <div className="fw-drawer-nav-group" role="group" aria-label="Record navigation" onKeyDown={(event) => {
            if (event.ctrlKey || event.metaKey || event.altKey) return
            if (event.key === 'ArrowUp' && previous) { event.preventDefault(); previous() }
            else if (event.key === 'ArrowDown' && next) { event.preventDefault(); next() }
          }}>
            <Button type="button" variant="secondary" size="compact" iconOnly disabled={!previous} onClick={previous} aria-label="Previous item" title="Previous (↑)">‹</Button>
            <Button type="button" variant="secondary" size="compact" iconOnly disabled={!next} onClick={next} aria-label="Next item" title="Next (↓)">›</Button>
          </div>
        )}
        {!mobile && <Button type="button" variant="secondary" size="compact" className="fw-drawer-expand-btn" aria-label={expanded ? 'Restore inspector width' : 'Expand inspector'} title={expanded ? 'Restore inspector width' : 'Expand inspector width'} onClick={() => setExpanded(v => !v)}>
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
            {expanded ? <path d="M9 3v6H3m12 12v-6h6M3 3l6 6m12 12-6-6" /> : <path d="M15 3h6v6M9 21H3v-6M21 3l-6 6M3 21l6-6" />}
          </svg>
          {expanded ? 'Restore' : 'Expand'}
        </Button>}
        <Button data-close type="button" variant="secondary" size="compact" iconOnly onClick={onClose} aria-label="Close details" title="Close (Esc)">×</Button>
      </div>
      <h3><span className="report-detail-identity">{displayIdentity}</span>{scope != null && <span className="report-detail-scope">{String(scope)}</span>}</h3>
    </div>
    {!finding && <div className="inspector-tabs"><TabBar ariaLabel="Inspector sections" tabs={tabs} activeId={activeTab} onChange={changeTab} /></div>}
    <div ref={scrollRef} className="finding-inspector-content" tabIndex={0}
      role={finding ? undefined : 'tabpanel'} id={finding ? undefined : tabId + '-panel-' + activeTab} aria-labelledby={finding ? undefined : tabId + '-' + activeTab}>
      {onReturn && <button type="button" className="finding-object-link" onClick={onReturn}>← Back to profile</button>}
      {(finding || activeTab === 'details') && <>
        {target && <button type="button" className="finding-object-link" onClick={onNavigate}>View {target.label.toLowerCase()} object →</button>}
        {profile ? <SecurityProfileDetails row={row} vendor={vendor} subsection={subsection} onRelationships={() => changeTab('relationships')} />
          : renderFieldSections(finding ? groups : mainGroups, subsection, vendor)}
        {!finding && <details className="inspector-advanced" key={key}><summary>Advanced fields &amp; report JSON</summary><AllFields groups={groups} primaryKeys={profile ? undefined : primaryKeys} subsection={subsection} vendor={vendor} /></details>}
        {target && <section className="finding-object-target"><h4>{target.label} object</h4>{target.rows.length ? target.rows.map((value, index) => <ReportValue key={index} value={safeValue(value)} subsection={subsection} vendor={vendor} />) : <p>No matching object was included in this report.</p>}</section>}
      </>}
      {!finding && activeTab === 'relationships' && <div className="inspector-relationship-content" key={key}>
        {fmcReferences && <section className="inspector-flat-section">
          <h4>Archived references</h4>
          {Array.isArray(row.referenced_by) && row.referenced_by.length ? row.referenced_by.map((value: unknown, index: number) => {
            const reference = value && typeof value === 'object' ? value as ReportRow : {}
            return <div key={index}>
              <ReportValue value={value} subsection={subsection} vendor={vendor} />
              {reference.owner_section === 'policies' && typeof reference.owner_id === 'string' && onNavigateObject &&
                <button type="button" className="finding-object-link" onClick={() => onNavigateObject(reference.owner_id as string, 'policies')}>
                  View access control rule →
                </button>}
            </div>
          }) : <p className="inspector-caption">No resolved incoming references were reported.</p>}
          <p className="inspector-caption">References cover the available archive evidence. Missing references do not establish that an object is unused.</p>
        </section>}
        {genericRelationships && supportedVendor && <RelationshipInspector inline expanded={expanded && !mobile} vendor={vendor} section={subsection} row={row} sourceEvidence={sourceEvidence} navigate={onNavigateObject} />}
        {checkpointVpn && <RelationshipViewer key={key} expanded={expanded && !mobile} model={checkpointVpnRelationships(row)} />}
        {checkpointReferences && subsection !== 'addresses' && <>
          <ObjectReferences row={row} />
          <p className="inspector-caption">Direct resolved references in collected configuration only; no references found does not establish safe deletion.</p>
        </>}
        {subsection === 'address_groups' && <AddressGroupExplorer row={row} onNavigateObject={onNavigateObject} />}
        {addressAnalysis && (vendor === 'fortigate' || vendor === 'palo_alto' || vendor === 'checkpoint') && typeof row.object_id === 'string' && sourceEvidence && onNavigateObject &&
          <ObjectAnalysisDetails key={key} mode="references" id={row.object_id} vendor={vendor} sourceEvidence={sourceEvidence} onNavigateObject={onNavigateObject} />}
        {subsection === 'addresses' && !addressAnalysis && (Array.isArray(row.incoming_references) && row.incoming_references.length ? <ObjectReferences row={row} onNavigateObject={onNavigateObject} /> : <p className="inspector-caption">No reference evidence reported. Coverage may be incomplete.</p>)}
        {profileRelationships && <SecurityProfileReferences inline row={row} subsection={subsection} navigate={onNavigateObject} />}
        {identityRelationships && supportedVendor && typeof row.object_id === 'string' && <IdentityReferences inline vendor={vendor} source={sourceEvidence} subsection={subsection}
          objectId={row.object_id} name={displayIdentity} scope={scope == null ? undefined : String(scope)} count={Number(row.identity_reference_count ?? 0)}
          occurrences={Number(row.identity_reference_occurrences ?? 0)} unresolved={Number(row.identity_unresolved_count ?? 0)} navigate={onNavigateObject} />}
      </div>}
      {!finding && activeTab === 'analysis' && addressAnalysis && (vendor === 'fortigate' || vendor === 'palo_alto' || vendor === 'checkpoint') && typeof row.object_id === 'string' && sourceEvidence && onNavigateObject &&
        <ObjectAnalysisDetails key={key} mode="overlaps" id={row.object_id} vendor={vendor} sourceEvidence={sourceEvidence} onNavigateObject={onNavigateObject} />}
    </div>
    {!finding && tabs.filter(t => t.id !== activeTab).map(t => <div key={t.id} hidden role="tabpanel" id={t.ariaControls} aria-labelledby={t.domId} />)}
  </dialog>
}

