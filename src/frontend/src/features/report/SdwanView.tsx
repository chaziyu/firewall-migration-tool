import { useMemo, useState } from 'react'
import type { SourceEvidence } from '../../storage/workspaceTypes'
import { TabBar } from '../../components/templates/TabBar'
import { SdwanDiagram } from './relationships/SdwanDiagram'
import { asRecord } from './reportFormatting'
import { SdwanDataTable } from './components/SdwanDataTable'
import {
  buildRuleRows,
  buildSlaRows,
  buildZoneMemberRows,
  RULE_COLUMNS,
  SLA_COLUMNS,
  titleStatus,
  ZONE_COLUMNS,
} from './presentation/sdwan'
import './SdwanView.css'

export function SdwanView({
  rows,
  scope,
  sourceEvidence,
  onNavigateObject,
  scopes = [],
  onScopeChange,
  onOpenRouteLookup,
}: {
  rows: Record<string, unknown>[]
  scope?: string
  scopes?: string[]
  onScopeChange?: (value: string) => void
  onOpenRouteLookup?: () => void
  sourceEvidence?: SourceEvidence | null
  onNavigateObject?: (id: string, section: string) => void
}) {
  const [view, setView] = useState<'table' | 'diagram'>('table')
  const [entryChoice, setEntryChoice] = useState('')
  const entries = useMemo(() => {
    const clean = rows.map(asRecord)
    if (!scope) return clean
    return clean.filter((entry) => String(entry.vdom ?? entry.scope ?? '') === scope)
  }, [rows, scope])

  const entryKey = (entry: Record<string, unknown>, i: number) => String(entry.object_id ?? `${entry.vdom ?? 'unknown'}:${i}`)
  const selectedEntry = entries.findIndex((entry, i) => entryKey(entry, i) === entryChoice)
  const activeEntry = selectedEntry < 0 ? 0 : selectedEntry
  return (
    <div className="sdwan-view">
      <div className="sdwan-view-toolbar">
        <TabBar variant="segmented" selectionMode="filter" ariaLabel="SD-WAN view" activeId={view} onChange={id => setView(id === 'diagram' ? 'diagram' : 'table')} tabs={[{ id: 'table', label: 'Table', icon: 'table' }, { id: 'diagram', label: 'Diagram', icon: 'diagram' }]} />
        {scopes.length > 0 && onScopeChange && <select aria-label="Filter report scope" value={scope ?? ''} onChange={e => onScopeChange(e.target.value)}><option value="">All scopes</option>{scopes.map(item => <option key={item}>{item}</option>)}</select>}
        {onOpenRouteLookup && <button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button>}
      </div>
      {!entries.length && <div className="sdwan-empty"><p>No SD-WAN configuration found.</p></div>}
      {view === 'diagram' && entries.length > 1 && <label>SD-WAN configuration <select aria-label="SD-WAN configuration" value={entryKey(entries[activeEntry], activeEntry)} onChange={e => setEntryChoice(e.target.value)}>{entries.map((entry, i) => <option key={entryKey(entry, i)} value={entryKey(entry, i)}>{String(entry.vdom ?? 'Scope not reported')} · {i + 1}</option>)}</select></label>}
      {entries.map((entry, idx) => {
        if (view === 'diagram' && idx !== activeEntry) return null
        const vdom = String(entry.vdom ?? 'root')
        const rawStatus = String(entry.status ?? '').trim()
        const statusLabel = rawStatus ? titleStatus(rawStatus) : 'Not reported'
        const statusBadge = rawStatus.toLowerCase() === 'enable'
          ? 'allow'
          : rawStatus.toLowerCase() === 'disable'
            ? 'deny'
            : 'muted'
        const lbMode = entry.load_balance_mode ? String(entry.load_balance_mode) : ''
        const zoneRows = view === 'table' ? buildZoneMemberRows(entry) : []
        const ruleRows = view === 'table' ? buildRuleRows(entry) : []
        const slaRows = view === 'table' ? buildSlaRows(entry) : []

        return (
          <div key={entryKey(entry, idx)} className="sdwan-vdom-group">
            <div className="sdwan-status-card">
              <div className="sdwan-status-left">
                <h3 className="sdwan-status-title">SD-WAN Status</h3>
                {entries.length > 1 && <span className="fw-badge fw-badge-info">VDOM: {vdom}</span>}
                {lbMode && <span className="sdwan-status-meta">Load Balance Mode: {lbMode}</span>}
              </div>
              <span className={`fw-badge fw-badge-${statusBadge}`}>{statusLabel}</span>
            </div>

            {view === 'diagram' ? <SdwanDiagram key={String(entry.object_id ?? `${vdom}-${idx}`)} entry={entry} source={sourceEvidence} navigate={onNavigateObject} /> : <>
            <SdwanDataTable
              title="SD-WAN Zones / Members"
              columns={ZONE_COLUMNS}
              rows={zoneRows}
              emptyText="No SD-WAN zones."
              csvFilename={`fg_sdwan_zones_${vdom}.csv`}
            />

            <SdwanDataTable
              title="SD-WAN Rules"
              columns={RULE_COLUMNS}
              rows={ruleRows}
              emptyText="No SD-WAN rules."
              csvFilename={`fg_sdwan_rules_${vdom}.csv`}
              highlightDisabled
              legend={[
                { label: 'Enabled (default)', variant: 'default' },
                { label: 'Disabled Rule (red)', variant: 'danger' },
              ]}
            />

            <SdwanDataTable
              title="Performance SLA"
              columns={SLA_COLUMNS}
              rows={slaRows}
              emptyText="No health checks configured."
              csvFilename={`fg_sdwan_sla_${vdom}.csv`}
            />
            </>}
          </div>
        )
      })}
    </div>
  )
}
