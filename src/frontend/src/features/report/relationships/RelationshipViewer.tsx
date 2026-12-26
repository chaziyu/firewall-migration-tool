import { useMemo, useState } from 'react'
import { relationshipPageTotal, relationshipStatusLabel, relationshipStatusTone, type RelationshipModel } from './model'
import styles from './RelationshipViewer.module.css'

type Props = {
  model: RelationshipModel
  navigate?: (id: string, section: string) => void
  serverPage?: { offset: number; total: number; loading: boolean; change: (offset: number) => void }
  initialGroup?: number
}
const PAGE_SIZE = 12
const relationLabels = { associated: 'Configuration association', direct: 'Direct reference', indirect: 'Indirect dependency' }

export function RelationshipViewer({ model, navigate, serverPage, initialGroup = 0 }: Props) {
  const [query, setQuery] = useState('')
  const [groupLabel, setGroupLabel] = useState(() => model.groups[initialGroup]?.label ?? model.groups[0]?.label)
  const [limits, setLimits] = useState<Record<string, number>>({})
  const groups = useMemo(() => model.groups.filter(g => (g.total ?? g.nodes.length) > 0 || g.nodes.length > 0), [model.groups])
  const selected = groups.find(g => g.label === groupLabel) ?? groups[0]
  const groupTotal = relationshipPageTotal(selected, selected?.nodes.length ?? 0)
  const q = query.trim().toLowerCase()
  const displayed = (serverPage ? (selected ? [selected] : []) : groups).map(group => ({
    group,
    matches: group.nodes.filter(node => !q || [node.label, node.detail, node.status ? relationshipStatusLabel(node.status) : '', node.evidence?.field ?? '', group.label, relationLabels[group.relation]].some(value => value.toLowerCase().includes(q))),
  }))
  const searchable = Boolean(serverPage) || groups.reduce((sum, g) => sum + g.nodes.length, 0) > PAGE_SIZE
  return <section className={styles.viewer} aria-label="Configuration relationships">
    {serverPage && groups.length > 1 && <label className={styles.filter}>Relationship
      <select value={selected?.label ?? ''} onChange={e => {
        setGroupLabel(e.target.value); setQuery(''); setLimits({})
        if (serverPage.offset) serverPage.change(0)
      }}>{groups.map(g => <option key={g.label} value={g.label}>{g.label} ({g.total ?? g.nodes.length})</option>)}</select>
    </label>}
    {searchable && <input className={styles.search} type="search" aria-label={serverPage ? 'Find references on this page' : 'Find relationships'} placeholder={serverPage ? 'Find on this page…' : 'Find related configuration…'} value={query} onChange={e => { setQuery(e.target.value); setLimits({}) }} />}
    {serverPage?.loading ? <p role="status">Loading reference occurrences…</p> : !groups.length ? <p className={styles.note} role="status">No relationship evidence reported. Coverage may be incomplete.</p> : <>
      {displayed.map(({ group, matches }) => {
        if (q && !matches.length && !serverPage) return null
        const limit = serverPage ? matches.length : limits[group.label] ?? PAGE_SIZE
        const sharedDetail = group.nodes.length > 1 && group.nodes[0]?.detail && group.nodes.every(n => n.detail === group.nodes[0].detail) ? group.nodes[0].detail : ''
        const sharedStatus = group.nodes.length > 1 && group.nodes[0]?.status && group.nodes.every(n => n.status === group.nodes[0].status) ? group.nodes[0].status : undefined
        return <section className={styles.records} key={group.label} aria-label={group.label}>
          <h4>{group.label} <span>{group.total ?? group.nodes.length}</span></h4>
          <p className={styles.relation}>{relationLabels[group.relation]}{sharedStatus && <> · {relationshipStatusLabel(sharedStatus)}</>}</p>
          {sharedDetail && <p className={styles.note}>{sharedDetail}</p>}
          {matches.length ? <ul className={styles.nodes}>{matches.slice(0, limit).map((node, i) => <li key={i} className={styles.listRow}>
            <div className={styles.listText}>
              {node.target && navigate ? <button type="button" className="text-button" onClick={() => { if (node.target) navigate(node.target.id, node.target.section) }}>{node.label}</button> : <strong>{node.label}</strong>}
              {node.detail && !sharedDetail && <small>{node.detail}</small>}
              {node.evidence && <small>{node.evidence.direction === 'incoming' ? 'References selected' : 'Referenced field'} · {node.evidence.field.replaceAll('_', ' ')}</small>}
            </div>
            {node.status && !sharedStatus && <span className={styles.status} data-tone={relationshipStatusTone(node.status)}>{relationshipStatusLabel(node.status)}</span>}
          </li>)}</ul>
            : <p className={styles.note}>{q ? 'No matching relationships on this page.' : group.empty || 'No evidence reported on this page.'}</p>}
          {!serverPage && matches.length > limit && <button type="button" className="text-button" onClick={() => setLimits(previous => ({ ...previous, [group.label]: limit + PAGE_SIZE }))}>Show {Math.min(PAGE_SIZE, matches.length - limit)} more ({limit} of {matches.length})</button>}
        </section>
      })}
      {!serverPage && q && !displayed.some(item => item.matches.length) && <p role="status" className={styles.note}>No matching relationships.</p>}
    </>}
    {serverPage && (serverPage.offset > 0 || groupTotal > 50) && <div className={styles.pager} aria-label="Reference occurrence pagination">
      <button type="button" className="secondary-button button-compact" disabled={serverPage.loading || !serverPage.offset} onClick={() => serverPage.change(Math.max(0, serverPage.offset - 50))}>Previous</button>
      <small aria-live="polite">{Math.min(serverPage.offset + 1, groupTotal)}–{Math.min(serverPage.offset + 50, groupTotal)} of {groupTotal}</small>
      <button type="button" className="secondary-button button-compact" disabled={serverPage.loading || serverPage.offset + 50 >= groupTotal} onClick={() => serverPage.change(serverPage.offset + 50)}>Next</button>
    </div>}
    <p className={styles.note}>{model.note}</p>
  </section>
}
