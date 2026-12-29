import { useMemo, useState, type ReactNode } from 'react'
import { ToolbarDisclosure } from '../../../components/templates/ToolbarDisclosure'
import { useRelationshipEvidence } from './useRelationshipEvidence'
import type { SourceEvidence } from '../../../storage/workspaceTypes'
import { fetchPolicyRelationships } from '../../source/sourceApi'
import type { ReportRow } from '../reportFormatting'
import { networkText, sdwanKindLabel, sdwanModel, sdwanNodes, type SdwanNode } from './networkModel'
import { relationshipStatusLabel, type RelationshipNode } from './model'
import { strOrDash } from '../presentation/sdwan'
import { DataTable, type DataTableColumn } from '../../../components/common/DataTable'
import tableStyles from '../../../components/common/DataTable.module.css'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import { downloadCsvRows } from '../presentation/columns'
import { ReportDetails } from '../ReportDetails'

const KIND_ORDER: SdwanNode['kind'][] = ['zone', 'member', 'rule', 'sla']
const KIND_GROUPS = { zone: 'Zones', member: 'Members', rule: 'Rules', sla: 'Health checks' }

const CATEGORY_LABELS: Record<string, string> = {
  'Member consumers': 'Members',
  'Policy consumers': 'Firewall policies',
  'Route consumers': 'Static routes',
  'Service rule consumers': 'Rules using this object',
  'Service rule SLA consumers': 'Rules using SLA targets',
  'Health check consumers': 'Monitoring health checks',
  'Central SNAT consumers': 'Central SNAT',
  'Traffic shaping consumers': 'Traffic shaping',
  'Policy route consumers': 'Policy routes',
}
const formatCategory = (label: string) => CATEGORY_LABELS[label] ?? label

const RELATIONSHIP_TYPES: Record<string, string> = {
  'Zone references': 'Zone',
  'Member references': 'Member',
  'Member consumers': 'Member',
  'Service rule consumers': 'Rule',
  'Service rule SLA consumers': 'Rule',
  'Health check references': 'Health check',
  'Health check consumers': 'Health check',
  'Policy consumers': 'Firewall policy',
  'Route consumers': 'Static route',
  'Central SNAT consumers': 'Central SNAT',
  'Traffic shaping consumers': 'Traffic shaping',
  'Policy route consumers': 'Policy route',
  'BGP neighbors': 'BGP neighbor',
  'SLA targets': 'SLA target',
  'Configured SLA thresholds': 'SLA target',
  'Existing findings': 'Finding',
}

function relationshipLabel(category: string, kind: SdwanNode['kind'] | undefined): string {
  if (category === 'Zone references') return kind === 'member' ? 'Member of' : 'References zone'
  if (category === 'Member consumers') return 'Contains member'
  if (category === 'Member references') return kind === 'sla' ? 'Monitors member' : 'References member'
  if (category === 'Service rule consumers' || category === 'Service rule SLA consumers') return 'Used by rule'
  if (category === 'Health check consumers') return 'Monitored by'
  if (category === 'Health check references' || category === 'SLA targets') return 'References SLA'
  if (category === 'Policy consumers') return 'Referenced by policy'
  if (category === 'Route consumers') return 'Referenced by route'
  if (category === 'Central SNAT consumers') return 'Referenced by SNAT'
  if (category === 'Configured SLA thresholds') return 'Configured threshold'
  return formatCategory(category)
}

type ReferenceRow = { id: string; category: string; categoryLabel: string; name: string; type: string; relationship: string; field: string; scope: string; status: string; detail: string; node: RelationshipNode }

export function SdwanReferences({ entry, source, navigate, scopeControls, initialFocus }: {
  entry: ReportRow; source?: SourceEvidence | null; navigate?: (id: string, section: string) => void; scopeControls?: ReactNode; initialFocus?: string
}) {
  const nodes = useMemo(() => sdwanNodes(entry), [entry])
  const initialNode = useMemo(() => {
    if (!initialFocus) return nodes[0]
    const exact = nodes.find(n => n.id === initialFocus)
    if (exact) return exact
    const label = initialFocus.replace(/\s*\(#(\d+)\)$/, ' #$1')
    const matches = nodes.filter(n => n.label === label)
    return matches.length === 1 ? matches[0] : nodes[0]
  }, [initialFocus, nodes])
  const [objectQuery, setObjectQuery] = useState('')
  const [focus, setFocus] = useState(() => initialNode?.id ?? '')
  const [category, setCategory] = useState('')
  const [query, setQuery] = useState('')
  const [selectedId, setSelectedId] = useState('')
  const selected = nodes.find(n => n.id === focus) ?? initialNode
  const matchingObjects = useMemo(() => {
    const q = objectQuery.trim().toLowerCase()
    return nodes.filter(n => !q || [n.label, n.detail, sdwanKindLabel[n.kind]].some(value => value.toLowerCase().includes(q)))
  }, [nodes, objectQuery])
  const id = networkText(entry.object_id)
  const { data, error, loading, retry } = useRelationshipEvidence(true, 'fortigate', source, 'sdwan', id, fetchPolicyRelationships)
  const model = useMemo(() => selected ? sdwanModel(entry, nodes, selected, data?.edges ?? []) : null, [entry, nodes, selected, data])
  const groups = useMemo(() => (model?.groups ?? []).filter(group => group.nodes.length), [model])
  const rows = useMemo<ReferenceRow[]>(() => groups.flatMap(group => group.nodes.map((node, index) => {
    const edge = node.evidence && data?.edges.find(e => e.source_id === node.evidence?.sourceId && e.field === node.evidence?.field && e.category === group.label)
    return { id: group.label + ':' + index, category: group.label, categoryLabel: formatCategory(group.label), name: node.label,
      type: RELATIONSHIP_TYPES[group.label] ?? 'Configuration',
      relationship: relationshipLabel(group.label, selected?.kind),
      field: node.evidence?.field ?? '—', scope: edge ? strOrDash(edge.scope) : strOrDash(entry.vdom ?? entry.scope),
      status: node.status ? relationshipStatusLabel(node.status) : 'Not reported', detail: node.detail, node }
  })), [groups, data, entry, selected?.kind])
  const activeCategory = groups.some(group => group.label === category) ? category : ''
  const filtered = useMemo(() => rows.filter(row => (!activeCategory || row.category === activeCategory) && [row.name, row.type, row.relationship, row.category, row.categoryLabel, row.field, row.scope, row.status, row.detail].some(value => value.toLowerCase().includes(query.trim().toLowerCase()))), [rows, activeCategory, query])
  const selectedRow = filtered.find(row => row.id === selectedId)
  function selectFocus(next: string) {
    setFocus(next); setObjectQuery(''); setCategory(''); setQuery(''); setSelectedId('')
  }
  function openReference(row: ReferenceRow) {
    const target = row.node.target
    if (target?.section === 'sdwan-local') selectFocus(target.id)
    else if (target && navigate) navigate(target.id, target.section)
    else setSelectedId(row.id)
  }
  const columns: DataTableColumn<ReferenceRow>[] = [
    { key: 'name', label: 'Name', widthPx: 280, cellText: r => r.name, customIdentityCell: true,
      renderCell: r => <button type="button" className={`${tableStyles.identityBtn} ${tableStyles.wrapCell}`} onClick={event => { event.stopPropagation(); openReference(r) }} title={r.node.target && (r.node.target.section === 'sdwan-local' || navigate) ? 'Open referenced configuration' : 'View reference details'}>{r.name}</button> },
    { key: 'type', label: 'Type', widthPx: 150, cellText: r => r.type },
    { key: 'relationship', label: 'Relationship', widthPx: 200, cellText: r => r.relationship },
    { key: 'status', label: 'Resolution', widthPx: 115, cellText: r => r.status },
  ]
  return <section className="sdwan-references" aria-label="SD-WAN references">
    <FilterToolbar layout="inline" className="sdwan-reference-toolbar" query={query} onQueryChange={value => { setQuery(value); setSelectedId('') }} placeholder="Filter rows…" searchLabel="Search references" filters={<>
      <div className="sdwan-reference-picker">
        <ToolbarDisclosure label={selected?.label ?? 'Select object'}>
          <input type="search" className="sdwan-picker-search" aria-label="Find SD-WAN object" placeholder="Find object…" value={objectQuery} onChange={e => setObjectQuery(e.target.value)} />
          {KIND_ORDER.map(kind => {
            const items = matchingObjects.filter(node => node.kind === kind)
            return items.length > 0 && <section className="sdwan-picker-group" key={kind} aria-label={KIND_GROUPS[kind]}>
              <strong>{KIND_GROUPS[kind]}</strong>
              {items.map(node => <button key={node.id} type="button" className="sdwan-picker-option" aria-pressed={selected?.id === node.id} onClick={event => {
                const disclosure = event.currentTarget.closest('details')
                selectFocus(node.id)
                if (disclosure) { disclosure.open = false; disclosure.querySelector('summary')?.focus() }
              }}>{node.label}</button>)}
            </section>
          })}
          {!matchingObjects.length && <span className="sdwan-note">No matching objects.</span>}
          {scopeControls && <div className="sdwan-picker-scope">{scopeControls}</div>}
        </ToolbarDisclosure>
      </div>
      <select className="sdwan-reference-category" aria-label="Relationship category" value={activeCategory} onChange={e => { setCategory(e.target.value); setSelectedId('') }}>
        <option value="">All relationships</option>{groups.map(group => <option key={group.label} value={group.label}>{formatCategory(group.label)} ({group.nodes.length})</option>)}
      </select>
    </>} actions={<button type="button" className="secondary-button button-compact" disabled={!filtered.length} title="Export filtered references, including source evidence" onClick={() => downloadCsvRows(['name', 'category', 'field', 'scope', 'status', 'detail', 'type', 'relationship', 'native_category'], filtered.map(row => ({ name: row.name, category: row.categoryLabel, field: row.field, scope: row.scope, status: row.status, detail: row.detail, type: row.type, relationship: row.relationship, native_category: row.category })), 'sdwan_references.csv')}>CSV</button>} />
    {!id || !source ? <p className="sdwan-note">Cross-section references unavailable.</p> : loading ? <p className="sdwan-note" role="status">Loading references…</p> : error ? <div className="sdwan-reference-status" role="alert"><span>{error}</span><button type="button" className="secondary-button button-compact" onClick={retry}>Retry</button></div> : null}
    <DataTable layout="fill" rows={filtered} totalCount={rows.length} columns={columns} rowKey={row => row.id} selectedRow={selectedRow ?? null} onRowClick={row => setSelectedId(row.id)}
      resizable resetKey={[selected?.id, activeCategory, query].join(':')} ariaLabel="SD-WAN references" emptyMessage={loading ? 'Loading reference evidence…' : 'No matching configured references.'} wrapClassName="report-table-wrap" tableClassName="report-table fw-table" />
    {selectedRow && <ReportDetails row={{ name: selectedRow.name, type: selectedRow.type, relationship: selectedRow.relationship, resolution: selectedRow.status, field: selectedRow.field, scope: selectedRow.scope, evidence: selectedRow.detail, native_category: selectedRow.category, note: 'Configured associations only; live forwarding is unknown.' }} subsection="SD-WAN Reference" vendor="fortigate" onClose={() => setSelectedId('')} />}
  </section>
}
