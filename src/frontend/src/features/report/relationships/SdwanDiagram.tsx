import { useMemo, useState } from 'react'
import { useRelationshipEvidence } from './useRelationshipEvidence'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchPolicyRelationships } from '../../source/sourceApi'
import type { ReportRow } from '../reportFormatting'
import { networkText, sdwanKindLabel, sdwanModel, sdwanNodes } from './networkModel'
import { relationshipStatusLabel, type RelationshipNode } from './model'
import { resolveSdwanMembership, strOrDash } from '../presentation/sdwan'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { downloadCsvRows } from '../presentation/columns'

export function SdwanDiagram({ entry, onView, onReferences }: {
  entry: ReportRow
  onView: (view: 'members' | 'rules' | 'sla' | 'references') => void
  onReferences: (id: string) => void
}) {
  const { zones, memberships } = useMemo(() => resolveSdwanMembership(entry), [entry])
  const nodes = useMemo(() => sdwanNodes(entry), [entry])
  const zoneNodes = nodes.filter(node => node.kind === 'zone')
  const memberNodes = nodes.filter(node => node.kind === 'member')
  const unassigned = memberships.filter(item => item.zoneIndex === null)
  return <section className="sdwan-overview" aria-label="Configured SD-WAN topology">
    <div className="sdwan-overview-summary">
      <strong>Configured topology</strong>
      <span>Scope: {strOrDash(entry.vdom ?? entry.scope)}</span>
      <button type="button" className="text-button" onClick={() => onView('members')}>{memberships.length} members</button>
      <button type="button" className="text-button" onClick={() => onView('rules')}>{nodes.filter(n => n.kind === 'rule').length} rules</button>
      <button type="button" className="text-button" onClick={() => onView('sla')}>{nodes.filter(n => n.kind === 'sla').length} health checks</button>
    </div>
    <div className="sdwan-topology-scroll" data-workspace-viewport="fill">
      {!zones.length && !memberships.length && <p className="sdwan-note">No configured zone or member records reported.</p>}
      <div className="sdwan-zone-grid">
        {zones.map((zone, index) => {
          const assigned = memberships.filter(item => item.zoneIndex === index)
          return <section key={index} className="sdwan-zone-group" aria-label={'Zone ' + strOrDash(zone.name)}>
            <div className="sdwan-zone-node">
              <small>SD-WAN zone · {assigned.length} resolved members</small>
              <strong>{strOrDash(zone.name)}</strong>
              {zone.minimum_sla_meet_members != null && <small>Minimum SLA members: {strOrDash(zone.minimum_sla_meet_members)}</small>}
              <button type="button" className="text-button" onClick={() => onReferences(zoneNodes[index]?.id ?? '')}>View references</button>
            </div>
            {assigned.length ? <ul className="sdwan-member-branches">{assigned.map(item => <li key={memberships.indexOf(item)}>
              <button type="button" className="sdwan-member-node" onClick={() => onReferences(memberNodes[memberships.indexOf(item)]?.id ?? '')}>
                <strong>{strOrDash(item.member.interface)}</strong>
                <small>Member #{strOrDash(item.member.seq_num)} · Gateway {strOrDash(item.member.gateway)}</small>
                <small>Cost {strOrDash(item.member.cost)} · Priority {strOrDash(item.member.priority)}</small>
                {item.status === 'Default' && <small>Default zone membership</small>}
              </button>
            </li>)}</ul> : <p className="sdwan-note">No resolved member links.</p>}
          </section>
        })}
      </div>
      {unassigned.length > 0 && <section className="sdwan-unresolved" aria-label="Unresolved zone membership">
        <h4>Zone membership not resolved ({unassigned.length})</h4>
        <div className="sdwan-unresolved-grid">{unassigned.map(item => <button type="button" key={memberships.indexOf(item)} className="sdwan-member-node" onClick={() => onReferences(memberNodes[memberships.indexOf(item)]?.id ?? '')}>
          <strong>{strOrDash(item.member.interface)} · #{strOrDash(item.member.seq_num)}</strong>
          <small>{item.name ? 'Zone: ' + item.name + ' · ' : ''}{item.status}</small>
          <small>Gateway {strOrDash(item.member.gateway)}</small>
        </button>)}</div>
      </section>}
    </div>
    <p className="sdwan-note">Configured and vendor-default zone membership; unresolved references are shown separately. Live link health, current ISP and traffic selection are unknown.</p>
  </section>
}

type ReferenceRow = { id: string; category: string; name: string; field: string; scope: string; status: string; detail: string; node: RelationshipNode }
const REF_COLUMNS: DataTableColumn<ReferenceRow>[] = [
  { key: 'name', label: 'Referenced configuration', widthPx: 230, cellText: r => r.name },
  { key: 'category', label: 'Relationship', widthPx: 160, cellText: r => r.category },
  { key: 'field', label: 'Field', widthPx: 115, cellText: r => r.field },
  { key: 'scope', label: 'Scope', widthPx: 95, cellText: r => r.scope },
  { key: 'status', label: 'Resolution', widthPx: 110, cellText: r => r.status },
  { key: 'detail', label: 'Evidence', widthPx: 240, cellText: r => r.detail },
]

export function SdwanReferences({ entry, source, navigate, initialFocus = '' }: {
  entry: ReportRow; source?: SourceEvidence | null; navigate?: (id: string, section: string) => void; initialFocus?: string
}) {
  const nodes = useMemo(() => sdwanNodes(entry), [entry])
  const [focus, setFocus] = useState(initialFocus)
  const [category, setCategory] = useState('')
  const [query, setQuery] = useState('')
  const [selectedId, setSelectedId] = useState('')
  const selected = nodes.find(n => n.id === focus) ?? nodes[0]
  const id = networkText(entry.object_id)
  const { data, error, loading, retry } = useRelationshipEvidence(true, 'fortigate', source, 'sdwan', id, fetchPolicyRelationships)
  const model = useMemo(() => selected ? sdwanModel(entry, nodes, selected, data?.edges ?? []) : null, [entry, nodes, selected, data])
  const rows = useMemo<ReferenceRow[]>(() => (model?.groups ?? []).flatMap(group => group.nodes.map((node, index) => {
    const edge = node.evidence && data?.edges.find(e => e.source_id === node.evidence?.sourceId && e.field === node.evidence?.field && e.category === group.label)
    return { id: group.label + ':' + index, category: group.label, name: node.label,
      field: node.evidence?.field ?? '—', scope: edge ? strOrDash(edge.scope) : strOrDash(entry.vdom ?? entry.scope),
      status: node.status ? relationshipStatusLabel(node.status) : 'Not reported', detail: node.detail, node }
  })), [model, data, entry])
  const filtered = useMemo(() => rows.filter(row => (!category || row.category === category) && [row.name, row.category, row.field, row.scope, row.status, row.detail].some(value => value.toLowerCase().includes(query.trim().toLowerCase()))), [rows, category, query])
  const selectedRow = filtered.find(row => row.id === selectedId)
  function selectFocus(next: string) { setFocus(next); setCategory(''); setQuery(''); setSelectedId('') }
  function openSelected() {
    const target = selectedRow?.node.target
    if (!target) return
    if (target.section === 'sdwan-local') selectFocus(target.id)
    else navigate?.(target.id, target.section)
  }
  return <section className="sdwan-references" aria-label="SD-WAN references">
    <FilterToolbar query={query} onQueryChange={value => {setQuery(value); setSelectedId('')}} placeholder="Search references…" filters={<>
      <select aria-label="SD-WAN reference focus" value={selected?.id ?? ''} onChange={e => selectFocus(e.target.value)} disabled={!nodes.length}>
        {!nodes.length && <option value="">No SD-WAN items</option>}
        {nodes.map(node => <option key={node.id} value={node.id}>{sdwanKindLabel[node.kind]} · {node.label}</option>)}
      </select>
      <select aria-label="Relationship category" value={category} onChange={e => {setCategory(e.target.value); setSelectedId('')}}>
        <option value="">All relationships</option>{model?.groups.filter(group => group.nodes.length).map(group => <option key={group.label} value={group.label}>{group.label} ({group.nodes.length})</option>)}
      </select>
    </>} actions={<>
      <button type="button" className="secondary-button button-compact" disabled={!selectedRow?.node.target || (selectedRow.node.target.section !== 'sdwan-local' && !navigate)} onClick={openSelected}>Open configuration</button>
      <button type="button" className="secondary-button button-compact" disabled={!filtered.length} onClick={() => downloadCsvRows(['name','category','field','scope','status','detail'], filtered.map(row => ({ name: row.name, category: row.category, field: row.field, scope: row.scope, status: row.status, detail: row.detail })), 'sdwan_references.csv')}>CSV</button>
    </>} />
    {!id || !source ? <p className="sdwan-note">Cross-section policy and route references unavailable.</p> : loading ? <p className="sdwan-note" role="status">Loading policy and route references…</p> : error ? <div className="sdwan-overview-summary" role="alert"><span>{error}</span><button type="button" className="secondary-button button-compact" onClick={retry}>Retry</button></div> : <p className="sdwan-note">Includes reported policy and static route references for the selected zone.</p>}
    <DataTable layout="fill" rows={filtered} totalCount={rows.length} columns={REF_COLUMNS} rowKey={row => row.id} selectedRow={selectedRow ?? null} onRowClick={row => setSelectedId(row.id)}
      resizable resetKey={[selected?.id, category, query].join(':')} ariaLabel="SD-WAN references" emptyMessage={loading ? 'Loading reference evidence…' : 'No matching explicit reference evidence.'} wrapClassName="report-table-wrap" tableClassName="report-table fw-table" />
    {selectedRow && <p className="sdwan-note" role="status">{selectedRow.name} · {selectedRow.detail || selectedRow.status}</p>}
    <p className="sdwan-note">References are configured associations, not observed forwarding or live link health.</p>
  </section>
}
