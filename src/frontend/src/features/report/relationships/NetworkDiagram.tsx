import { useMemo, useState } from 'react'
import type { ReportRow } from '../reportFormatting'
import { RelationshipViewer } from './RelationshipViewer'
import { networkText, topologyModel, topologyNodes, type TopologyNode } from './networkModel'
import styles from './NetworkDiagram.module.css'

const LIMIT = 12
export function TopologyDiagram({ rows, scope, scopes, onScopeChange, onOpen }: {
  rows: ReportRow[]; scope: string; scopes: string[]; onScopeChange: (scope: string) => void; onOpen: (row: ReportRow) => void
}) {
  const [query, setQuery] = useState('')
  const [selectedId, setSelectedId] = useState('')
  const [childPage, setChildPage] = useState(0)
  const [showEvidence, setShowEvidence] = useState(false)
  const nodes = useMemo(() => topologyNodes(rows), [rows])
  const scoped = useMemo(() => nodes.filter(n => !scope || networkText(n.row.scope ?? n.row.vdom) === scope), [nodes, scope])
  const matching = useMemo(() => scoped.filter(n => (n.label + ' ' + n.detail).toLowerCase().includes(query.trim().toLowerCase())), [scoped, query])
  const selected = matching.find(n => n.id === selectedId) ?? matching[0]
  const options = matching.slice(0, 200)
  if (selected && !options.includes(selected)) options.push(selected)
  const parent = selected?.parentId ? nodes.find(n => n.id === selected.parentId) : undefined
  const children = useMemo(() => selected ? nodes.filter(n => n.parentId === selected.id) : [], [nodes, selected])
  function focus(node: TopologyNode) {
    setQuery(''); setSelectedId(node.id); setChildPage(0)
    const targetScope = networkText(node.row.scope ?? node.row.vdom)
    if (scope && scope !== targetScope) onScopeChange(scopes.includes(targetScope) ? targetScope : '')
  }
  const openRelated = (id: string) => { const n = nodes.find(node => node.id === id); if (n) focus(n) }
  const offset = Math.min(childPage * LIMIT, Math.max(0, Math.floor((children.length - 1) / LIMIT) * LIMIT))
  return <section className={styles.explorer} aria-label="Logical interface topology diagram">
    <div className={styles.controls}>
      {scopes.length > 0 && <label>Scope<select value={scope} onChange={e => { onScopeChange(e.target.value); setSelectedId(''); setChildPage(0) }}><option value="">All scopes</option>{scopes.map(s => <option key={s}>{s}</option>)}</select></label>}
      <label>Find interface<input value={query} onChange={e => { setQuery(e.target.value); setChildPage(0) }} placeholder="Name, scope or IP" /></label>
      <label>Focus<select value={selected?.id ?? ''} onChange={e => { setSelectedId(e.target.value); setChildPage(0) }} disabled={!matching.length}>
        {!matching.length && <option value="">No matching interfaces</option>}
        {options.map(n => <option key={n.id} value={n.id}>{n.label} · {n.detail || 'scope not reported'}</option>)}
      </select></label>
    </div>
    {matching.length > 200 && <p className={styles.note}>Showing first 200 matching choices; narrow the search to locate other records.</p>}
    {selected ? <>
      <div className={styles.heading}><h3>{selected.label}</h3><button type="button" className="secondary-button button-compact" onClick={() => onOpen(selected.row)}>Open configuration</button></div>
      <div className={styles.canvas} data-wide-branch={children.length > 0 && children.length <= 3}>
        {parent && <><button type="button" className={styles.node} onClick={() => focus(parent)}><small>Parent / attachment</small><strong>{parent.label}</strong><small>{parent.detail}</small></button><div className={styles.connector} aria-hidden="true" /></>}
        <div className={styles.selected}><small>Focused configuration</small><strong>{selected.label}</strong><small>{selected.detail}</small></div>
        {children.length > 0 && <><div className={styles.childrenConnector} aria-hidden="true" /><div className={styles.children} role="group" aria-label="Child and member interfaces">
          {children.slice(offset, offset + LIMIT).map(n => <div className={styles.child} key={n.id}><button type="button" className={styles.node} onClick={() => focus(n)}><small>{networkText(n.row.topology_relation_type ?? n.row.relationship_type) || 'Child / member'}</small><strong>{n.label}</strong><small>{n.detail}</small></button></div>)}
        </div></>}
        {children.length > LIMIT && <div className={styles.heading}><button type="button" className="secondary-button button-compact" disabled={!offset} onClick={() => setChildPage(offset / LIMIT - 1)}>Previous</button><small>{offset + 1}–{Math.min(offset + LIMIT, children.length)} of {children.length}</small><button type="button" className="secondary-button button-compact" disabled={offset + LIMIT >= children.length} onClick={() => setChildPage(offset / LIMIT + 1)}>Next</button></div>}
        {!parent && !children.length && <p className={styles.note}>No resolved hierarchy connections reported.</p>}
      </div>
      <details className="fw-expander" onToggle={e => setShowEvidence(e.currentTarget.open)}><summary>Relationship evidence and findings</summary>{showEvidence && <RelationshipViewer key={selected.id} model={topologyModel(nodes, selected)} navigate={openRelated} />}</details>
    </> : <p role="status">No matching topology records.</p>}
    <p className={styles.note}>Diagram has its own focus and search. Table filters and collapsed rows do not hide relationship evidence. Links represent logical configuration, not physical cabling.</p>
  </section>
}
