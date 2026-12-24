import { useMemo, useState } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { TabBar } from '../../components/templates/TabBar'
import { SdwanDiagram, SdwanReferences } from './relationships/SdwanDiagram'
import { asRecord, asRows } from './reportFormatting'
import { SdwanDataTable } from './components/SdwanDataTable'
import { buildRuleRows, buildSlaRows, buildZoneMemberRows, RULE_COLUMNS, SLA_COLUMNS, titleStatus, ZONE_COLUMNS } from './presentation/sdwan'
import './SdwanView.css'

type View = 'overview' | 'members' | 'rules' | 'sla' | 'references'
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
  const [view, setView] = useState<View>('overview')
  const [entryChoice, setEntryChoice] = useState('')
  const [referenceFocus, setReferenceFocus] = useState('')
  const entries = useMemo(() => rows.map(asRecord).filter(entry => !scope || String(entry.vdom ?? entry.scope ?? '') === scope), [rows, scope])
  const selectedIndex = entries.findIndex((entry, i) => entryKey(entry, i) === entryChoice)
  const index = Math.max(0, selectedIndex)
  const entry = entries[index]
  const vdom = String(entry?.vdom ?? entry?.scope ?? 'Not reported')
  const rawStatus = String(entry?.status ?? '').trim()
  const status = titleStatus(rawStatus, 'Not reported')
  const statusTone = rawStatus.toLowerCase() === 'enable' ? 'allow' : rawStatus.toLowerCase() === 'disable' ? 'deny' : 'muted'
  const zoneRows = useMemo(() => entry && view === 'members' ? buildZoneMemberRows(entry) : [], [entry, view])
  const ruleRows = useMemo(() => entry && view === 'rules' ? buildRuleRows(entry) : [], [entry, view])
  const slaRows = useMemo(() => entry && view === 'sla' ? buildSlaRows(entry) : [], [entry, view])
  function changeView(next: View) { setView(next); setReferenceFocus('') }

  return <div className="sdwan-view">
    <TabBar compact selectionMode="filter" ariaLabel="SD-WAN subsections" activeId={view} onChange={id => changeView(id as View)} tabs={[
      { id: 'overview', label: 'Overview' },
      { id: 'members', label: 'Members', count: asRows(entry?.members).length },
      { id: 'rules', label: 'Rules', count: asRows(entry?.services).length },
      { id: 'sla', label: 'Performance SLA', count: asRows(entry?.health_checks).length },
      { id: 'references', label: 'References' },
    ]} />
    <div className="sdwan-view-toolbar">
      {entry && <div className="sdwan-status-left"><span className={'fw-badge fw-badge-' + statusTone}>{status}</span>
        <span className="sdwan-status-meta">Configured status{entry.load_balance_mode ? ' · ' + String(entry.load_balance_mode) : ''}</span></div>}
      {scopes.length > 0 && onScopeChange && <select aria-label="Filter report scope" value={scope ?? ''} onChange={e => {setReferenceFocus(''); onScopeChange(e.target.value)}}><option value="">All scopes</option>{scopes.map(item => <option key={item}>{item}</option>)}</select>}
      {entries.length > 1 && <select aria-label="SD-WAN configuration" value={entryKey(entry, index)} onChange={e => {setEntryChoice(e.target.value); setReferenceFocus('')}}>
        {entries.map((item, i) => <option key={entryKey(item, i)} value={entryKey(item, i)}>{String(item.vdom ?? item.scope ?? 'Not reported')} · Configuration {i + 1}</option>)}
      </select>}
      {onOpenRouteLookup && <button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button>}
    </div>
    {!entry ? <p className="sdwan-empty">No SD-WAN configuration found.</p> :
      <div key={entryKey(entry, index) + ':' + view} className="sdwan-vdom-group">
        {view === 'overview' && <SdwanDiagram entry={entry} onView={changeView} onReferences={id => {setReferenceFocus(id); setView('references')}} />}
        {view === 'members' && <SdwanDataTable title="SD-WAN Zones / Members" columns={ZONE_COLUMNS} rows={zoneRows} emptyText="No SD-WAN zones or members." csvFilename={'fg_sdwan_zones_' + vdom + '.csv'} />}
        {view === 'rules' && <SdwanDataTable title="SD-WAN Rules" columns={RULE_COLUMNS} rows={ruleRows} emptyText="No SD-WAN rules." csvFilename={'fg_sdwan_rules_' + vdom + '.csv'} highlightDisabled />}
        {view === 'sla' && <SdwanDataTable title="Performance SLA" columns={SLA_COLUMNS} rows={slaRows} emptyText="No health checks configured." csvFilename={'fg_sdwan_sla_' + vdom + '.csv'} />}
        {view === 'references' && <SdwanReferences entry={entry} source={sourceEvidence} navigate={onNavigateObject} initialFocus={referenceFocus} />}
      </div>}
  </div>
}
