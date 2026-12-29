import { useMemo, useState } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { TabBar } from '../../components/templates/TabBar'
import { SdwanReferences } from './relationships/SdwanReferences'
import { asRecord, asRows } from './reportFormatting'
import { SdwanDataTable } from './components/SdwanDataTable'
import { buildRuleRows, buildSlaRows, buildSlaTargetRows, buildSdwanTopologyRows, buildZoneMemberRows, RULE_COLUMNS, SLA_COLUMNS, SLA_TARGET_COLUMNS, TOPOLOGY_COLUMNS, titleStatus, ZONE_COLUMNS } from './presentation/sdwan'
import './SdwanView.css'

type View = 'topology' | 'members' | 'rules' | 'sla' | 'references'
const entryKey = (entry: Record<string, unknown>, index: number) => String(entry.object_id ?? (String(entry.vdom ?? 'unknown') + ':' + index))

export function SdwanView({ rows, scope, sourceEvidence, onNavigateObject, scopes = [], onScopeChange, onOpenRouteLookup }: {
  rows: Record<string, unknown>[]
  scope?: string
  scopes?: string[]
  onScopeChange?: (value: string) => void
  onOpenRouteLookup?: () => void
  sourceEvidence?: SourceEvidence | null
  onNavigateObject?: (id: string, section: string) => void
}) {
  const [view, setView] = useState<View>('topology')
  const [slaView, setSlaView] = useState('checks')
  const [entryChoice, setEntryChoice] = useState('')
  const [navState, setNavState] = useState<{ query: string; refFocus: string; nonce: number }>({ query: '', refFocus: '', nonce: 0 })
  function jumpTo(nextView: View, opts: { query?: string; refFocus?: string } = {}) {
    setView(nextView)
    setNavState(prev => ({ query: opts.query ?? '', refFocus: opts.refFocus ?? '', nonce: prev.nonce + 1 }))
  }
  const entries = useMemo(() => rows.map(asRecord).filter(entry => !scope || String(entry.vdom ?? entry.scope ?? '') === scope), [rows, scope])
  const selectedIndex = entries.findIndex((entry, i) => entryKey(entry, i) === entryChoice)
  const index = Math.max(0, selectedIndex)
  const entry = entries[index]
  const vdom = String(entry?.vdom ?? entry?.scope ?? 'Not reported')
  const rawStatus = String(entry?.status ?? '').trim()
  const status = rawStatus.toLowerCase() === 'enable' ? 'Enabled' : rawStatus.toLowerCase() === 'disable' ? 'Disabled' : titleStatus(rawStatus, 'Not reported')
  const scopeControls = <>
    {entry && <div className="sdwan-filter-meta"><span>Status: {status}</span><span>Global balance: {String(entry.load_balance_mode ?? 'Not reported')}</span></div>}
    {scopes.length > 1 && onScopeChange && <label>Scope<select aria-label="Filter report scope" value={scope ?? ''} onChange={e => onScopeChange(e.target.value)}><option value="">All scopes</option>{scopes.map(item => <option key={item}>{item}</option>)}</select></label>}
    {entries.length > 1 && <label>Configuration<select aria-label="SD-WAN configuration" value={entryKey(entry, index)} onChange={e => setEntryChoice(e.target.value)}>{entries.map((item, i) => <option key={entryKey(item, i)} value={entryKey(item, i)}>{String(item.vdom ?? item.scope ?? 'Not reported')} · {i + 1}</option>)}</select></label>}
  </>
  const topologyRows = useMemo(() => entry && view === 'topology' ? buildSdwanTopologyRows(entry) : [], [entry, view])
  const zoneRows = useMemo(() => entry && view === 'members' ? buildZoneMemberRows(entry) : [], [entry, view])
  const ruleRows = useMemo(() => entry && view === 'rules' ? buildRuleRows(entry) : [], [entry, view])
  const slaRows = useMemo(() => entry && view === 'sla' ? buildSlaRows(entry) : [], [entry, view])
  const targetRows = useMemo(() => entry && view === 'sla' && slaView === 'targets' ? buildSlaTargetRows(entry) : [], [entry, view, slaView])

  return <div className="sdwan-view">
    <TabBar compact selectionMode="filter" ariaLabel="SD-WAN subsections" activeId={view} onChange={id => jumpTo(id as View)} tabs={[
      { id: 'topology', label: 'Topology' },
      { id: 'members', label: 'Members', count: asRows(entry?.members).length },
      { id: 'rules', label: 'Rules', count: asRows(entry?.services).length },
      { id: 'sla', label: 'Performance SLA', count: asRows(entry?.health_checks).length },
      { id: 'references', label: 'References' },
    ]} />
    {!entry ? <div className="sdwan-empty">{scopeControls}<p>No SD-WAN configuration found.</p></div> :
      <div key={entryKey(entry, index) + ':' + view + ':' + navState.nonce} className="sdwan-vdom-group">
        {view === 'topology' && <SdwanDataTable tree scopeControls={scopeControls} onOpenRouteLookup={onOpenRouteLookup} onNavigateObject={onNavigateObject} title="SD-WAN Topology" columns={TOPOLOGY_COLUMNS} rows={topologyRows} emptyText="No topology evidence. Reload the configuration if it was parsed by an older runtime." csvFilename={'fg_sdwan_topology_' + vdom + '.csv'}
          selectionActions={row => {
            const name = String(row.name ?? '')
            const ifaceName = name.replace(/\s*\(#\d+\)$/, '')
            return <>
              {row.relationship === 'Member' && ifaceName && <button type="button" className="secondary-button button-compact" onClick={() => jumpTo('members', { query: ifaceName })}>Members</button>}
              {(row.kind === 'Zone' || row.relationship === 'Member') && name && <button type="button" className="secondary-button button-compact" onClick={() => jumpTo('references', { refFocus: name })}>References</button>}
            </>
          }} />}
        {view === 'members' && <SdwanDataTable initialSearch={navState.query} scopeControls={scopeControls} onOpenRouteLookup={onOpenRouteLookup} title="SD-WAN Members" columns={ZONE_COLUMNS} rows={zoneRows} emptyText="No SD-WAN zones or members." csvFilename={'fg_sdwan_zones_' + vdom + '.csv'}
          selectionActions={row => {
            const iface = String(row.interface ?? '')
            const seq = row.seq != null && row.seq !== '—' ? ` #${row.seq}` : ''
            return iface && iface !== '—' ? <>
              <button type="button" className="secondary-button button-compact" onClick={() => jumpTo('rules', { query: iface })}>Rules</button>
              <button type="button" className="secondary-button button-compact" onClick={() => jumpTo('references', { refFocus: iface + seq })}>References</button>
            </> : null
          }} />}
        {view === 'rules' && <SdwanDataTable initialSearch={navState.query} scopeControls={scopeControls} onOpenRouteLookup={onOpenRouteLookup} title="SD-WAN Rules" columns={RULE_COLUMNS} rows={ruleRows} emptyText="No SD-WAN rules." csvFilename={'fg_sdwan_rules_' + vdom + '.csv'}
          selectionActions={row => {
            const detail = asRecord(row.detailRow)
            const hcList = Array.isArray(detail.health_check) ? detail.health_check.map(String).filter(Boolean) : []
            const firstHc = hcList[0] ?? (asRows(detail.sla)[0]?.health_check ? String(asRows(detail.sla)[0].health_check) : '')
            const ruleLabel = String(row.name !== '—' ? row.name : row.id)
            return <>
              {firstHc && <button type="button" className="secondary-button button-compact" onClick={() => { setSlaView('checks'); jumpTo('sla', { query: firstHc }) }}>SLA</button>}
              {ruleLabel && ruleLabel !== '—' && <button type="button" className="secondary-button button-compact" onClick={() => jumpTo('references', { refFocus: ruleLabel })}>References</button>}
            </>
          }} />}
        {view === 'sla' && <SdwanDataTable key={slaView} initialSearch={navState.query} scopeControls={scopeControls}
          viewControls={<TabBar compact variant="segmented" ariaLabel="Performance SLA views" activeId={slaView} onChange={setSlaView} tabs={[{ id: 'checks', label: 'Health checks' }, { id: 'targets', label: 'Targets' }]} />}
          title={slaView === 'targets' ? 'SLA Targets' : 'Performance SLA'}
          columns={slaView === 'targets' ? SLA_TARGET_COLUMNS : SLA_COLUMNS}
          rows={slaView === 'targets' ? targetRows : slaRows}
          emptyText={slaView === 'targets' ? 'No SLA targets configured.' : 'No health checks configured.'}
          csvFilename={'fg_sdwan_' + slaView + '_' + vdom + '.csv'}
          selectionActions={row => {
            const hcName = String(slaView === 'targets' ? row.health_check : row.name)
            return hcName && hcName !== '—' ? <>
              <button type="button" className="secondary-button button-compact" onClick={() => jumpTo('rules', { query: hcName })}>Rules</button>
              <button type="button" className="secondary-button button-compact" onClick={() => jumpTo('references', { refFocus: hcName })}>References</button>
            </> : null
          }} />}
        {view === 'references' && <SdwanReferences entry={entry} source={sourceEvidence} navigate={onNavigateObject} scopeControls={scopeControls} initialFocus={navState.refFocus} />}
      </div>}
  </div>
}
