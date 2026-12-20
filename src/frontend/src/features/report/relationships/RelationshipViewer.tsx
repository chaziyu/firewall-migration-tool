import { useId, useMemo, useRef, useState } from 'react'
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
  const [view, setView] = useState<'diagram' | 'list'>('list')
  const [query, setQuery] = useState('')
  const [groupLabel, setGroupLabel] = useState(() => model.groups[initialGroup]?.label ?? model.groups[0]?.label)
  const [selectedIndex, setSelectedIndex] = useState<number | null>(null)
  const [page, setPage] = useState(0)
  const [expanded, setExpanded] = useState(false)
  const modal = useRef<HTMLDialogElement>(null)
  const trigger = useRef<HTMLButtonElement>(null)
  const titleId = useId()
  const detailsId = useId()
  const groups = useMemo(
    () => model.groups.filter(g => (g.total ?? g.nodes.length) > 0 || g.nodes.length > 0),
    [model.groups],
  )
  const group = useMemo(() => groups.find(g => g.label === groupLabel) ?? groups[0], [groups, groupLabel])
  const groupTotal = relationshipPageTotal(group, group?.nodes.length ?? 0)
  const selected = selectedIndex === null ? undefined : group?.nodes[selectedIndex]
  const matches = useMemo(() => {
    const q = query.trim().toLowerCase()
    const nodes = group?.nodes ?? []
    return nodes.map((node, index) => ({ node, index })).filter(({ node }) => !q ||
      [node.label, node.detail, node.status ? relationshipStatusLabel(node.status) : '', node.evidence?.field ?? ''].some(value => value.toLowerCase().includes(q)))
  }, [group, query])
  const size = serverPage ? Math.max(1, matches.length) : PAGE_SIZE
  const offset = Math.min(page * size, Math.max(0, Math.floor((matches.length - 1) / size) * size))
  const visible = matches.slice(offset, offset + size)
  function chooseGroup(label: string) {
    if (label !== group?.label && serverPage?.offset) serverPage.change(0)
    setGroupLabel(label)
    setSelectedIndex(null)
    setPage(0)
    setQuery('')
  }
  function movePage(next: number) { setPage(next); setSelectedIndex(null) }
  function openExpanded() {
    if (modal.current && !modal.current.open && typeof modal.current.showModal === 'function') { modal.current.showModal(); setExpanded(true) }
  }
  function closeExpanded() { modal.current?.close() }
  function openSource(node: RelationshipNode) {
    if (!node.target || !navigate) return
    if (modal.current?.open) modal.current.close()
    navigate(node.target.id, node.target.section)
  }
  const sharedProps = {
    model, groups, group, groupTotal, selected, matches, visible, size, offset,
    view, query, selectedIndex, detailsId, serverPage, navigate,
    onViewChange: (id: 'diagram' | 'list') => { setView(id); setSelectedIndex(null); setQuery(''); setPage(0) },
    onChooseGroup: chooseGroup,
    onQueryChange: (val: string) => { setQuery(val); setPage(0); setSelectedIndex(null) },
    onSelectIndex: setSelectedIndex,
    onMovePage: movePage,
    onServerPageChange: (nextOffset: number) => { setSelectedIndex(null); serverPage?.change(nextOffset) },
    onOpenExpanded: openExpanded,
    onOpenSource: openSource,
  }
  return <section className={styles.viewer} aria-label="Configuration relationships">
    <RelationshipBody {...sharedProps} triggerRef={trigger} />
    <dialog ref={modal} className={styles.expanded}
      aria-labelledby={titleId}
      onKeyDown={event => event.stopPropagation()}
      onCancel={event => event.stopPropagation()}
      onClose={event => { event.stopPropagation(); setExpanded(false); if (trigger.current?.isConnected) trigger.current.focus({ preventScroll: true }) }}>
      <header className={styles.header}><h3 id={titleId}>Relationships · {model.root.label}</h3><button type="button" className="secondary-button button-compact" onClick={closeExpanded}>Close</button></header>
      {expanded && <RelationshipBody {...sharedProps} inModal />}
    </dialog>
  </section>
}

function RelationshipBody({
  model, groups, group, groupTotal, selected, matches, visible, size, offset,
  view, query, selectedIndex, detailsId, serverPage, navigate, triggerRef, inModal = false,
  onViewChange, onChooseGroup, onQueryChange, onSelectIndex, onMovePage, onServerPageChange, onOpenExpanded, onOpenSource,
}: {
  model: RelationshipModel
  groups: RelationshipModel['groups']
  group: RelationshipModel['groups'][number] | undefined
  groupTotal: number
  selected: RelationshipNode | undefined
  matches: Array<{ node: RelationshipNode; index: number }>
  visible: Array<{ node: RelationshipNode; index: number }>
  size: number
  offset: number
  view: 'diagram' | 'list'
  query: string
  selectedIndex: number | null
  detailsId: string
  serverPage?: Props['serverPage']
  navigate?: Props['navigate']
  triggerRef?: React.RefObject<HTMLButtonElement | null>
  inModal?: boolean
  onViewChange: (id: 'diagram' | 'list') => void
  onChooseGroup: (label: string) => void
  onQueryChange: (val: string) => void
  onSelectIndex: React.Dispatch<React.SetStateAction<number | null>>
  onMovePage: (next: number) => void
  onServerPageChange: (nextOffset: number) => void
  onOpenExpanded: () => void
  onOpenSource: (node: RelationshipNode) => void
}) {
  return <div className={styles.content} data-layout={model.layout ?? 'dependency'}>
    {groups.length > 0 && <div className={styles.toolbar}>
      <TabBar variant="segmented" selectionMode="filter" ariaLabel="Relationship view" activeId={view}
        onChange={id => onViewChange(id as 'diagram' | 'list')} tabs={[{ id: 'list', label: 'List', icon: 'list' }, { id: 'diagram', label: 'Diagram', icon: 'diagram' }]} />
      {!inModal && <button ref={triggerRef} type="button" className="secondary-button button-compact" aria-haspopup="dialog" onClick={onOpenExpanded}>{view === 'diagram' ? 'Expand diagram' : 'Expand list'}</button>}
    </div>}
    {!groups.length && !serverPage?.loading && <p className={styles.note} role="status">No relationship evidence reported. Coverage may be incomplete.</p>}
    {serverPage?.loading && !groups.length && <p role="status">Loading reference occurrences…</p>}
    {groups.length > 0 && <>
    {view === 'list' && <div className={styles.listFilters}>
      {groups.length > 1 ? <label>Relationship<select value={group?.label ?? ''} onChange={e => onChooseGroup(e.target.value)}>{groups.map(g => <option key={g.label} value={g.label}>{g.label} ({g.total ?? g.nodes.length})</option>)}</select></label> : <strong>{group?.label} ({groupTotal || group?.nodes.length || 0})</strong>}
      <input type="search" aria-label={serverPage ? 'Find references on this page' : 'Find relationships'} placeholder={serverPage ? 'Find on this page…' : 'Find related configuration…'} value={query} onChange={e => onQueryChange(e.target.value)} />
    </div>}
    <div className={styles.workspace} data-view={view}>
      <div className={styles.canvas} data-view={view}>
        {view === 'diagram' && <div className={styles.overview} data-view={view}>
        <button type="button" className={styles.root} aria-pressed={selectedIndex === null} onClick={() => onSelectIndex(null)}>
          <small>Selected configuration</small><strong>{model.root.label}</strong>
        </button>
        <div className={styles.branches} data-view={view} role="group" aria-label="Relationship categories">
          {groups.map(g => <div key={g.label} className={styles.branch} data-relation={g.relation} data-active={g === group}>
            <button type="button" className={styles.group} aria-pressed={g === group} onClick={() => onChooseGroup(g.label)}>
              <span>{g.label}</span><strong>{g.total ?? g.nodes.length}</strong>
              <small>{relationLabels[g.relation]}</small>
            </button>
          </div>)}
        </div>
        </div>}
        {group && <section className={styles.records} data-layout={model.layout ?? 'dependency'} data-relation={group.relation} data-view={view} aria-label={group.label}>
          {view === 'diagram' && <h4>{group.label}</h4>}
          {serverPage?.loading ? <p role="status">Loading reference occurrences…</p> : visible.length ? <ul className={styles.nodes}>{visible.map(({node, index}) => <li key={index}>
            {view === 'diagram' ? <NodeButton node={node} selected={selectedIndex === index} select={() => onSelectIndex(current => current === index ? null : index)} />
              : <div className={styles.listRow}>
                <div className={styles.listText}>{node.target && navigate ? <button type="button" className="text-button" onClick={() => onOpenSource(node)}>{node.label}</button> : <strong>{node.label}</strong>}
                  {node.detail && <small>{node.detail}</small>}
                  {node.evidence && <small>{node.evidence.direction === 'incoming' ? 'References selected' : 'Referenced field'} · {node.evidence.field.replaceAll('_', ' ')}</small>}
                </div>
                {node.status && <span className={styles.status} data-tone={relationshipStatusTone(node.status)}>{relationshipStatusLabel(node.status)}</span>}
              </div>}
          </li>)}</ul> : <p className={styles.note}>{query.trim() ? 'No matching relationships.' : group.empty || 'No evidence reported on this page.'}</p>}
          {!serverPage && matches.length > size && <div className={styles.pager}>
            <button type="button" className="secondary-button button-compact" disabled={!offset} onClick={() => onMovePage(offset / size - 1)}>Previous</button>
            <small aria-live="polite">{offset + 1}–{Math.min(offset + size, matches.length)} of {matches.length}</small>
            <button type="button" className="secondary-button button-compact" disabled={offset + size >= matches.length} onClick={() => onMovePage(offset / size + 1)}>Next</button>
          </div>}
          {serverPage && !serverPage.loading && <p className={styles.note}>{visible.length} occurrences on this page</p>}
        </section>}
      </div>
      {view === 'diagram' && selected && <section className={styles.detail} aria-labelledby={detailsId + (inModal ? '-modal' : '')}>
        <h4 id={detailsId + (inModal ? '-modal' : '')}>Selected node</h4>
        <div aria-live="polite"><strong>{selected.label}</strong>
          <p>{selected.detail || 'No additional details reported.'}</p>
          {selected.status && <span className={styles.status} data-tone={relationshipStatusTone(selected.status)}>{relationshipStatusLabel(selected.status)}</span>}
        </div>
        {selected.target && navigate && <button type="button" className="secondary-button button-compact" onClick={() => onOpenSource(selected)}>Open configuration</button>}
      </section>}
    </div></>}
    {serverPage && (serverPage.offset > 0 || groupTotal > 50) && <div className={styles.pager} aria-label="Reference occurrence pagination">
      <button type="button" className="secondary-button button-compact" disabled={serverPage.loading || !serverPage.offset} onClick={() => onServerPageChange(Math.max(0, serverPage.offset - 50))}>Previous</button>
      <small aria-live="polite">{Math.min(serverPage.offset + 1, groupTotal)}–{Math.min(serverPage.offset + 50, groupTotal)} of {groupTotal}</small>
      <button type="button" className="secondary-button button-compact" disabled={serverPage.loading || serverPage.offset + 50 >= groupTotal} onClick={() => onServerPageChange(serverPage.offset + 50)}>Next</button>
    </div>}
    {view === 'diagram' && groups.length > 0 && <div className={styles.legend} role="group" aria-label="Relationship legend">
      {groups.some(g => g.relation === 'direct') && <span><i />Direct configured reference</span>}
      {groups.some(g => g.relation === 'associated') && <span><i data-associated />Configuration association / finding</span>}
      {groups.some(g => g.relation === 'indirect') && <span><i data-indirect />Indirect dependency</span>}
    </div>}
    <p className={styles.note}>{model.note}</p>
  </div>
}
