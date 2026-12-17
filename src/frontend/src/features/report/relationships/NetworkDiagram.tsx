import { useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { FilterToolbar } from '../../../components/templates/FilterToolbar'
import type { ReportRow } from '../reportFormatting'
import { networkText, topologyModel, topologyNodes, type TopologyNode } from './networkModel'
import { relationshipStatusLabel, type RelationshipGroup } from './model'
import { buildTopologyOverview, topologyGroupPage, topologyRecordLabel, topologyAddress, topologyScope, TOPOLOGY_PAGE_SIZE, type OverviewNode, type TopologyGroup } from './topologyOverview'
import styles from './TopologyOverview.module.css'

const GROUP_PAGE = 6
const compactText = (value: unknown) => networkText(value)
function kindTone(kind: string) {
  return kind === 'Aggregate' || kind === 'Switch' ? 'aggregate' : kind === 'VLAN / sub-interface' || kind === 'VPN / tunnel' ? 'logical' : kind === 'Zone' ? 'zone' : 'physical'
}

function DiagramNode({ node, selected, related, onSelect }: { node: OverviewNode; selected: boolean; related: boolean; onSelect: (id: string, trigger: HTMLButtonElement) => void }) {
  const address = topologyAddress(node.row.ip ?? node.row.ipv4_addresses ?? node.row.ipv6_address)
  const disabled = ['disable', 'disabled'].includes(compactText(node.row.status).toLowerCase()) || node.row.disabled === true || node.row.disabled === 'yes'
  const issue = !!compactText(node.row.topology_issues) || !!compactText(node.row.issues)
  return <button type="button" className={styles.node} data-kind={kindTone(node.kind)} data-related={related} data-disabled={disabled} data-issue={issue}
    aria-pressed={selected} onClick={event => onSelect(node.id, event.currentTarget)} title={node.detail || node.label}>
    <span className={styles.nodeTitle}><strong>{node.label}</strong><small>{topologyRecordLabel(node)}{disabled ? ' · Disabled' : ''}{issue ? ' · Topology issue' : ''}</small></span>
    {address && <small className={styles.address}>{address}</small>}
  </button>
}

function GroupDiagram({ group, page, collapsed, selected, related, onSelect, onToggle, onPage }: {
  group: TopologyGroup; page: number; collapsed: boolean; selected: string; related: Set<string>
  onSelect: (id: string, trigger: HTMLButtonElement) => void; onToggle: () => void; onPage: (page: number) => void
}) {
  const visible = topologyGroupPage(group, page)
  const visibleIds = new Set(visible.nodes.map(n => n.id))
  const lookup = new Map(group.nodes.map(n => [n.id, n]))
  const children = new Map<string, OverviewNode[]>()
  const roots: OverviewNode[] = []
  for (const n of visible.nodes) {
    if (n.parentId && visibleIds.has(n.parentId)) {
      const list = children.get(n.parentId) ?? []
      list.push(n); children.set(n.parentId, list)
    } else roots.push(n)
  }
  const button = (n: OverviewNode) => <DiagramNode node={n} selected={selected === n.id} related={related.has(n.id)} onSelect={onSelect} />
  function branch(n: OverviewNode): ReactNode {
    const kids = children.get(n.id) ?? []
    return <li key={n.id} className={styles.branch}>
      {n.parentId && !visibleIds.has(n.parentId) && <small className={styles.offPage}>Parent: {lookup.get(n.parentId)?.label ?? 'Outside current page'}</small>}
      {button(n)}
      {kids.length > 0 && <ul className={styles.branches}>{kids.map(branch)}</ul>}
    </li>
  }
  return <section className={styles.group} data-hierarchy={group.kind === 'hierarchy'}>
    <button type="button" className={styles.groupHeader} aria-expanded={!collapsed} onClick={onToggle}>
      <span className={styles.chevron} aria-hidden="true">{collapsed ? '›' : '⌄'}</span>
      <span className={styles.groupTitle}><strong>{group.kind === 'hierarchy' && !collapsed ? 'Configured hierarchy' : group.label}</strong><small>{group.scope || 'Scope not reported'}</small></span>
      <span className={styles.count}>{group.nodes.length}</span>
    </button>
    {!collapsed && <div className={styles.groupBody}>
      {group.kind === 'hierarchy' ? <ul className={styles.tree}>{roots.map(branch)}</ul>
        : <div className={styles.standalone}>{visible.nodes.map(n => <div key={n.id}>{button(n)}</div>)}</div>}
      {visible.pages > 1 && <div className={styles.pager}>
        <button type="button" className="secondary-button button-compact" disabled={visible.page === 0} onClick={() => onPage(visible.page - 1)}>Previous</button>
        <small>Page {visible.page + 1} of {visible.pages}</small>
        <button type="button" className="secondary-button button-compact" disabled={visible.page + 1 >= visible.pages} onClick={() => onPage(visible.page + 1)}>Next</button>
      </div>}
    </div>}
  </section>
}

function EvidenceGroup({ group, onRelated }: { group: RelationshipGroup; onRelated: (id: string) => void }) {
  const [page, setPage] = useState(0)
  const size = 8
  const lastPage = Math.max(0, Math.ceil(group.nodes.length / size) - 1)
  const current = Math.min(page, lastPage)
  return <section className={styles.evidence}>
    <h4>{group.label} <small>({group.nodes.length})</small></h4>
    <ul>{group.nodes.slice(current * size, (current + 1) * size).map((n, i) => <li key={i}>
      {n.target?.section === 'topology-local' ? <button type="button" className="text-button" onClick={() => onRelated(n.target!.id)}>{n.label}</button> : <strong>{n.label}</strong>}
      {n.detail && <small>{n.detail}</small>}
      {n.status && <small>{relationshipStatusLabel(n.status)}</small>}
    </li>)}</ul>
    {lastPage > 0 && <div className={styles.pager}><button type="button" className="secondary-button button-compact" disabled={!current} onClick={() => setPage(current - 1)}>Previous</button><small>{current + 1} / {lastPage + 1}</small><button type="button" className="secondary-button button-compact" disabled={current === lastPage} onClick={() => setPage(current + 1)}>Next</button></div>}
  </section>
}

/** A non-modal top-layer inspector: opening it never changes canvas width.
 *  Manual popover also works inside the expanded native dialog.
 */
function TopologyDetailsOverlay({ children, onClose }: { children: ReactNode; onClose: () => void }) {
  const ref = useRef<HTMLElement>(null)
  useEffect(() => {
    const panel = ref.current
    if (panel && typeof panel.showPopover === 'function' && !panel.matches(':popover-open')) {
      panel.showPopover()
      panel.querySelector<HTMLButtonElement>('[data-topology-close]')?.focus({ preventScroll: true })
    }
    return () => { if (panel && typeof panel.hidePopover === 'function' && panel.matches(':popover-open')) panel.hidePopover() }
  }, [])
  return <aside ref={ref} popover="manual" className={styles.inspector} aria-label="Selected interface details"
    onKeyDown={event => { if (event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); onClose() } }}>
    {children}
  </aside>
}

export function TopologyDiagram({ rows, scope, scopes, onScopeChange, onOpen, viewControl, onOpenRouteLookup }: {
  rows: ReportRow[]; scope: string; scopes: string[]; onScopeChange: (scope: string) => void; onOpen: (row: ReportRow) => void
  viewControl?: ReactNode; onOpenRouteLookup?: () => void
}) {
  const [query, setQuery] = useState('')
  const deferred = useDeferredValue(query)
  const [kind, setKind] = useState('')
  const [selectedId, setSelectedId] = useState('')
  const [groupPage, setGroupPage] = useState(0)
  const [pages, setPages] = useState<Record<string, number>>({})
  const [collapsed, setCollapsed] = useState<Set<string>>(() => new Set())
  const [zoom, setZoom] = useState(100)
  const [expanded, setExpanded] = useState(false)
  const dialog = useRef<HTMLDialogElement>(null)
  const expandButton = useRef<HTMLButtonElement>(null)
  const openingConfig = useRef(false)
  const selectionTrigger = useRef<HTMLButtonElement | null>(null)
  const nodes = useMemo(() => topologyNodes(rows), [rows])
  const overview = useMemo(() => buildTopologyOverview(nodes, scope, deferred, kind), [nodes, scope, deferred, kind])
  const scopeOptions = useMemo(() => [...new Set([...scopes, ...nodes.map(topologyScope).filter(Boolean)])].sort(), [scopes, nodes])
  const allVisible = useMemo(() => overview.groups.flatMap(g => g.nodes), [overview])
  const selected = allVisible.find(n => n.id === selectedId)
  const parent = selected?.parentId ? allVisible.find(n => n.id === selected.parentId) : undefined
  const children = selected ? allVisible.filter(n => n.parentId === selected.id) : []
  const related = new Set([...(parent ? [parent.id] : []), ...children.map(n => n.id)])
  const evidence = useMemo(() => selected ? topologyModel(nodes, selected).groups.filter(g => g.nodes.length && !['Parent / attachment', 'Child / member interfaces'].includes(g.label)) : [], [nodes, selected])
  const pagesCount = Math.max(1, Math.ceil(overview.groups.length / GROUP_PAGE))
  const currentPage = Math.min(groupPage, pagesCount - 1)
  const shown = overview.groups.slice(currentPage * GROUP_PAGE, (currentPage + 1) * GROUP_PAGE)
  function resetView() { setGroupPage(0); setPages({}); setCollapsed(new Set()); setSelectedId('') }
  function changeQuery(value: string) { setQuery(value); resetView() }
  function changeScope(value: string) { setKind(''); resetView(); onScopeChange(value) }
  function changeKind(value: string) { setKind(value); resetView() }
  function focusRelated(id: string) {
    const target = nodes.find(n => n.id === id)
    if (!target) return
    const nextScope = scope && topologyScope(target) !== scope ? (scopeOptions.includes(topologyScope(target)) ? topologyScope(target) : '') : scope
    const next = buildTopologyOverview(nodes, nextScope, '', '')
    const index = next.groups.findIndex(g => g.nodes.some(n => n.id === id))
    if (index < 0) return
    const group = next.groups[index], itemIndex = group.nodes.findIndex(n => n.id === id)
    setQuery(''); setKind(''); setSelectedId(id); setGroupPage(Math.floor(index / GROUP_PAGE))
    setPages({ [group.id]: Math.floor(Math.max(0, itemIndex - (group.kind === 'hierarchy' ? 1 : 0)) / TOPOLOGY_PAGE_SIZE) })
    setCollapsed(new Set())
    if (nextScope !== scope) onScopeChange(nextScope)
  }
  function clearSelection() {
    setSelectedId('')
    if (selectionTrigger.current?.isConnected) selectionTrigger.current.focus({ preventScroll: true })
  }
  function selectNode(id: string, trigger: HTMLButtonElement) {
    selectionTrigger.current = trigger
    setSelectedId(current => current === id ? '' : id)
  }
  function openConfig(node: TopologyNode) {
    setSelectedId('')
    if (dialog.current?.open) { openingConfig.current = true; dialog.current.close() }
    onOpen(node.row)
  }
  function expand() {
    if (dialog.current && !dialog.current.open) { openingConfig.current = false; dialog.current.showModal(); setExpanded(true) }
  }
  function toolbar(inModal = false) {
    return <FilterToolbar query={query} onQueryChange={changeQuery} placeholder="Find interface, scope or IP…"
      filters={<><select className={styles.select} aria-label="Topology scope" value={scope} onChange={e => changeScope(e.target.value)}>
        <option value="">All scopes</option>{scopeOptions.map(s => <option key={s}>{s}</option>)}</select>
        <select className={styles.select} aria-label="Interface type" value={kind} onChange={e => changeKind(e.target.value)}><option value="">All interface types</option>{overview.kinds.map(k => <option key={k}>{k}</option>)}</select></>}
      actions={<>{!inModal && viewControl}{!inModal && onOpenRouteLookup && <button type="button" className="secondary-button button-compact" onClick={onOpenRouteLookup}>Route Lookup</button>}
        <div className={styles.zoom} role="group" aria-label="Diagram zoom">
          <button type="button" aria-label="Zoom out" title="Zoom out" disabled={zoom <= 80} onClick={() => setZoom(z => Math.max(80, z - 10))}>−</button>
          <span>{zoom}%</span>
          <button type="button" aria-label="Zoom in" title="Zoom in" disabled={zoom >= 140} onClick={() => setZoom(z => Math.min(140, z + 10))}>+</button>
        </div><button type="button" className="secondary-button button-compact" onClick={() => setZoom(100)} title="Reset zoom to responsive fit width">Fit width</button>
        {!inModal && <button ref={expandButton} type="button" className="secondary-button button-compact" aria-haspopup="dialog" onClick={expand}>Expand</button>}</>} />
  }
  function overviewContent() {
    return <>
      <div className={styles.overviewHeader}><div><h3>Logical network topology</h3>
        <p>{overview.visible} of {overview.total} records · {overview.links} hierarchy links · {overview.groups.length} groups{(query || kind) && ' · includes matching context'}</p></div>
      </div>
      <div className={styles.workspace} onKeyDown={event => { if (selected && event.key === 'Escape') { event.preventDefault(); event.stopPropagation(); clearSelection() } }}>
        <div className={styles.canvas}>
          {pagesCount > 1 && <div className={styles.pager}><button type="button" className="secondary-button button-compact" disabled={!currentPage} onClick={() => setGroupPage(currentPage - 1)}>Previous groups</button><small>Groups {currentPage * GROUP_PAGE + 1}–{Math.min((currentPage + 1) * GROUP_PAGE, overview.groups.length)} of {overview.groups.length}</small><button type="button" className="secondary-button button-compact" disabled={currentPage + 1 >= pagesCount} onClick={() => setGroupPage(currentPage + 1)}>Next groups</button></div>}
          {overview.cyclic > 0 && <p role="status" className={styles.note}>{overview.cyclic} records have cyclic hierarchy links; those links are withheld.</p>}
          {!shown.length ? <p role="status" className={styles.empty}>No matching topology records.</p> : <div className={styles.groups} style={{ zoom: zoom / 100 }}>
            {shown.map(group => <GroupDiagram key={group.id} group={group} page={pages[group.id] ?? 0} collapsed={collapsed.has(group.id)} selected={selectedId} related={related}
              onSelect={selectNode} onToggle={() => setCollapsed(current => {
                const next = new Set(current); if (next.has(group.id)) next.delete(group.id); else next.add(group.id); return next
              })} onPage={page => setPages(current => ({ ...current, [group.id]: page }))} />)}
          </div>}
        </div>
        {selected && <TopologyDetailsOverlay onClose={clearSelection}>
          <div className={styles.inspectorHeader}><div><h3>{selected.label}</h3><small>{topologyRecordLabel(selected)} · {topologyScope(selected) || 'Scope not reported'}</small></div><button type="button" className="secondary-button button-compact" onClick={clearSelection} data-topology-close aria-label="Clear interface selection">×</button></div>
          <dl>{[['IP address / endpoint', topologyAddress(selected.row.ip ?? selected.row.ipv4_addresses)], ['IPv6', selected.row.ipv6_address ?? selected.row.ipv6_addresses], ['Role', selected.row.role], ['VLAN ID', selected.row.vlanid ?? selected.row.vlan_id ?? selected.row.tag], ['Management access', selected.row.allowaccess ?? selected.row.management_access ?? selected.row.management_profile]].map(([label, value]) => compactText(value) && <div key={String(label)}><dt>{String(label)}</dt><dd>{compactText(value)}</dd></div>)}</dl>
          {parent && <section className={styles.evidence}><h4>Parent / attachment</h4><button type="button" className="text-button" onClick={() => focusRelated(parent.id)}>{parent.label}</button></section>}
          {children.length > 0 && <EvidenceGroup key={selected.id + ':children'} group={{ label: 'Child / member interfaces in view', relation: 'associated', nodes: children.map(n => ({ label: n.label, detail: topologyRecordLabel(n), target: { id: n.id, section: 'topology-local' } })) }} onRelated={focusRelated} />}
          {evidence.map(group => <EvidenceGroup key={selected.id + ':' + group.label} group={group} onRelated={focusRelated} />)}
          {!parent && !children.length && !evidence.length && <p className={styles.note}>No additional relationships reported in this view.</p>}
          <button type="button" className="secondary-button button-compact" onClick={() => openConfig(selected)}>Open configuration</button>
        </TopologyDetailsOverlay>}
      </div>
      <p className={styles.note}>Lines represent reported logical parent/member relationships, not physical cabling or live connectivity. Select a node for details.</p>
    </>
  }
  return <section className={styles.explorer} aria-label="Logical interface topology">
    {toolbar()}
    {!expanded && overviewContent()}
    <dialog ref={dialog} className={styles.expanded} aria-label="Expanded logical network topology" onKeyDown={e => e.stopPropagation()} onCancel={e => e.stopPropagation()} onClose={() => { setExpanded(false); if (!openingConfig.current) expandButton.current?.focus(); openingConfig.current = false }}>
      <header className={styles.modalHeader}><strong>Logical network topology</strong><button type="button" className="secondary-button button-compact" onClick={() => dialog.current?.close()}>Close</button></header>
      {expanded && <div className={styles.explorer}>{toolbar(true)}{overviewContent()}</div>}
    </dialog>
  </section>
}
