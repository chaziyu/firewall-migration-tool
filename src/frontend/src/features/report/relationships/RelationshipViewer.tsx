import { useId, useRef, useState } from 'react'
import { TabBar } from '../../../components/templates/TabBar'
import { relationshipPageTotal, relationshipStatusLabel, relationshipStatusTone, type RelationshipModel, type RelationshipNode } from './model'
import styles from './RelationshipViewer.module.css'

type Props = {
  model: RelationshipModel
  navigate?: (id: string, section: string) => void
  // Server-paged results already have a single external pager.
  serverPage?: { offset: number; total: number; loading: boolean; change: (offset: number) => void }
  initialGroup?: number
}
const PAGE_SIZE = 12
const relationLabels = { associated: 'Configuration association', direct: 'Direct reference', indirect: 'Indirect dependency' }
function NodeButton({ node, selected, select }: { node: RelationshipNode; selected: boolean; select: () => void }) {
  return <button type="button" className={styles.node} aria-pressed={selected} onClick={select}>
    <span>{node.label}</span>
    {node.evidence && <small>{node.evidence.direction === 'incoming' ? 'References selected' : 'Referenced field'} · {node.evidence.field.replaceAll('_', ' ')}</small>}
    {node.status && <small data-tone={relationshipStatusTone(node.status)}>{relationshipStatusLabel(node.status)}</small>}
  </button>
}
export function RelationshipViewer({ model, navigate, serverPage, initialGroup = 0 }: Props) {
  const [view, setView] = useState<'diagram' | 'list'>('diagram')
  const [groupLabel, setGroupLabel] = useState(() => model.groups[initialGroup]?.label ?? model.groups[0]?.label)
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null)
  const [page, setPage] = useState(0)
  const [expanded, setExpanded] = useState(false)
  const modal = useRef<HTMLDialogElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const titleId = useId()
  const detailsId = useId()
  const group = model.groups.find(g => g.label === groupLabel) ?? model.groups[0]
  const groupTotal = relationshipPageTotal(group, serverPage?.total ?? 0)
  const selected = selectedIndex === null ? model.root : group?.nodes[selectedIndex] ?? model.root
  const size = serverPage ? Math.max(1, group?.nodes.length ?? 0) : PAGE_SIZE
  const offset = Math.min(page * size, Math.max(0, Math.floor(((group?.nodes.length ?? 0) - 1) / size) * size))
  const visible = group?.nodes.slice(offset, offset + size) ?? []
  function chooseGroup(index: number) {
    if (model.groups[index]?.label !== group?.label && serverPage?.offset) serverPage.change(0)
    setGroupLabel(model.groups[index]?.label)
    setSelectedIndex(null)
    setPage(0)
  }
  function movePage(next: number) { setPage(next); setSelectedIndex(null) }
  function openExpanded() {
    if (modal.current && !modal.current.open && typeof modal.current.showModal === 'function') { modal.current.showModal(); setExpanded(true) }
  }
  function closeExpanded() { modal.current?.close() }
  function openSource(node: RelationshipNode) {
    if (!node.target || !navigate) return
    if (modal.current?.open) closeExpanded()
    navigate(node.target.id, node.target.section)
  }
  function content(inModal = false) {
    return <div className={styles.content} data-layout={model.layout ?? 'dependency'}>
      <div className={styles.toolbar}>
        <TabBar variant="segmented" selectionMode="filter" ariaLabel="Relationship view" activeId={view}
          onChange={id => setView(id as 'diagram' | 'list')} tabs={[{ id: 'diagram', label: 'Diagram', icon: 'diagram' }, { id: 'list', label: 'List', icon: 'list' }]} />
        {!inModal && <button ref={trigger} type="button" className="secondary-button button-compact" aria-haspopup="dialog" onClick={openExpanded}>{view === 'diagram' ? 'Expand diagram' : 'Expand list'}</button>}
      </div>
      <div className={styles.workspace}>
        <div className={styles.canvas} data-view={view}>
          <div className={styles.overview} data-view={view}>
          <button type="button" className={styles.root} aria-pressed={selectedIndex === null} onClick={() => setSelectedIndex(null)}>
            <small>Selected configuration</small><strong>{model.root.label}</strong>
          </button>
          <div className={styles.branches} data-view={view} role="group" aria-label="Relationship categories">
            {model.groups.map((g, index) => <div key={g.label} className={styles.branch} data-relation={g.relation} data-active={g === group}>
              <button type="button" className={styles.group} aria-pressed={g === group} onClick={() => chooseGroup(index)}>
                <span>{g.label}</span><strong>{g.total ?? g.nodes.length}</strong>
                <small>{relationLabels[g.relation]}</small>
              </button>
            </div>)}
          </div>
          </div>
          {group && <section className={styles.records} data-layout={model.layout ?? 'dependency'} data-relation={group.relation} data-view={view} aria-label={group.label}>
            <h4>{group.label}</h4>
            {serverPage?.loading ? <p role="status">Loading reference occurrences…</p> : visible.length ? <ul className={styles.nodes}>{visible.map((node, index) => <li key={offset + index}>
              {view === 'diagram' ? <NodeButton node={node} selected={selectedIndex === offset + index} select={() => setSelectedIndex(offset + index)} />
                : <div className={styles.listRow}><NodeButton node={node} selected={selectedIndex === offset + index} select={() => setSelectedIndex(offset + index)} />
                  <small>{node.detail}</small>{node.target && navigate && <button type="button" className="text-button" onClick={() => openSource(node)}>Open {node.label}</button>}</div>}
            </li>)}</ul> : <p className={styles.note}>{group.empty || 'No evidence reported.'}</p>}
            {!serverPage && group.nodes.length > size && <div className={styles.pager}>
              <button type="button" className="secondary-button button-compact" disabled={!offset} onClick={() => movePage(offset / size - 1)}>Previous</button>
              <small aria-live="polite">{offset + 1}–{Math.min(offset + size, group.nodes.length)} of {group.nodes.length}</small>
              <button type="button" className="secondary-button button-compact" disabled={offset + size >= group.nodes.length} onClick={() => movePage(offset / size + 1)}>Next</button>
            </div>}
            {serverPage && !serverPage.loading && <p className={styles.note}>{visible.length} occurrences on this page</p>}
          </section>}
        </div>
        <section className={styles.detail} aria-labelledby={detailsId + (inModal ? '-modal' : '')}>
          <h4 id={detailsId + (inModal ? '-modal' : '')}>Selected node</h4>
          <div aria-live="polite"><strong>{selected.label}</strong>
            <p>{selected.detail || 'No additional details reported.'}</p>
            {selected.status && <span className={styles.status} data-tone={relationshipStatusTone(selected.status)}>{relationshipStatusLabel(selected.status)}</span>}
          </div>
          {selected.target && navigate && <button type="button" className="secondary-button button-compact" onClick={() => openSource(selected)}>Open configuration</button>}
        </section>
      </div>
      {serverPage && (serverPage.offset > 0 || groupTotal > 50) && <div className={styles.pager} aria-label="Reference occurrence pagination">
        <button type="button" className="secondary-button button-compact" disabled={serverPage.loading || !serverPage.offset} onClick={() => { setSelectedIndex(null); serverPage.change(Math.max(0, serverPage.offset - 50)) }}>Previous</button>
        <small aria-live="polite">{Math.min(serverPage.offset + 1, groupTotal)}–{Math.min(serverPage.offset + 50, groupTotal)} of {groupTotal}</small>
        <button type="button" className="secondary-button button-compact" disabled={serverPage.loading || serverPage.offset + 50 >= groupTotal} onClick={() => { setSelectedIndex(null); serverPage.change(serverPage.offset + 50) }}>Next</button>
      </div>}
      <div className={styles.legend} role="group" aria-label="Relationship legend">
        {model.groups.some(g => g.relation === 'direct') && <span><i />Direct configured reference</span>}
        {model.groups.some(g => g.relation === 'associated') && <span><i data-associated />Configuration association / finding</span>}
        {model.groups.some(g => g.relation === 'indirect') && <span><i data-indirect />Indirect dependency</span>}
      </div>
      <p className={styles.note}>{model.note}</p>
    </div>
  }
  return <section className={styles.viewer} aria-label="Configuration relationships">
    {content()}
    <dialog ref={modal} className={styles.expanded}
      aria-labelledby={titleId}
      onKeyDown={event => event.stopPropagation()}
      onCancel={event => event.stopPropagation()}
      onClose={event => { event.stopPropagation(); setExpanded(false); if (trigger.current?.isConnected) trigger.current.focus() }}>
      <header className={styles.header}><h3 id={titleId}>Relationships · {model.root.label}</h3><button type="button" className="secondary-button button-compact" onClick={closeExpanded}>Close</button></header>
      {expanded && content(true)}
    </dialog>
  </section>
}
