import { useState } from 'react'
import type { RelationshipGroup, RelationshipModel, RelationshipNode } from './model'
import styles from './RelationshipViewer.module.css'

const PAGE_SIZE = 8
function Node({ node, navigate }: { node: RelationshipNode; navigate?: (id: string, section: string) => void }) {
  return <li className={styles.node}>
    {node.target && navigate ? <button type="button" className="text-button" onClick={() => navigate(node.target!.id, node.target!.section)}>{node.label}</button> : <strong>{node.label}</strong>}
    {node.detail && <small>{node.detail}</small>}
    {node.status && <small className={styles.status}>{node.status}</small>}
  </li>
}
function Group({ group, navigate }: { group: RelationshipGroup; navigate?: (id: string, section: string) => void }) {
  const [page, setPage] = useState(0)
  const offset = Math.min(page * PAGE_SIZE, Math.max(0, Math.floor((group.nodes.length - 1) / PAGE_SIZE) * PAGE_SIZE))
  return <section className={styles.group} data-relation={group.relation} aria-label={group.label}>
    <h5>{group.label} ({group.nodes.length})</h5>
    {group.nodes.length ? <ul className={styles.nodes}>{group.nodes.slice(offset, offset + PAGE_SIZE).map((item, i) => <Node key={offset + i} node={item} navigate={navigate} />)}</ul>
      : <p className={styles.note}>{group.empty || 'No evidence reported.'}</p>}
    {group.nodes.length > PAGE_SIZE && <div className={styles.pager}>
      <button type="button" className="secondary-button button-compact" disabled={!offset} onClick={() => setPage(offset / PAGE_SIZE - 1)}>Previous</button>
      <small aria-live="polite">{offset + 1}–{Math.min(offset + PAGE_SIZE, group.nodes.length)} of {group.nodes.length}</small>
      <button type="button" className="secondary-button button-compact" disabled={offset + PAGE_SIZE >= group.nodes.length} onClick={() => setPage(offset / PAGE_SIZE + 1)}>Next</button>
    </div>}
  </section>
}
export function RelationshipViewer({ model, navigate }: { model: RelationshipModel; navigate?: (id: string, section: string) => void }) {
  return <section className={styles.viewer} aria-label="Configuration relationship diagram">
    <div className={styles.root}><small>Selected configuration</small><strong>{model.root.label}</strong>{model.root.detail && <small>{model.root.detail}</small>}</div>
    <div className={styles.branches}>{model.groups.map(group => <Group key={group.label} group={group} navigate={navigate} />)}</div>
    <p className={styles.note}>{model.note}</p>
  </section>
}
