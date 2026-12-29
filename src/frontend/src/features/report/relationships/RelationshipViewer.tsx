import { useId, useMemo, useState, type ReactNode } from 'react'
import {
  classifyRelationshipGroup,
  relationshipPageTotal,
  relationshipStatusLabel,
  relationshipStatusTone,
  semanticRoleLabel,
  type RelationshipGroup,
  type RelationshipModel,
  type RelationshipNode,
} from './model'
import styles from './RelationshipViewer.module.css'

type Props = {
  model: RelationshipModel
  navigate?: (id: string, section: string) => void
  serverPage?: { offset: number; total: number; loading: boolean; change: (offset: number) => void }
  initialGroup?: number
  expanded?: boolean
  headerSlot?: ReactNode
  headerSlotLabel?: string
}

const PAGE_SIZE = 12
const relationLabels = { associated: 'Configuration association', direct: 'Direct reference', indirect: 'Indirect dependency' }

function CategoryIcon({ title }: { title: string }) {
  const key = title.toLowerCase()
  if (key.includes('network') || key.includes('interface') || key.includes('route') || key.includes('zone')) {
    return (
      <svg className={styles.categoryIcon} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="8" cy="3.2" r="1.7" />
        <circle cx="3.2" cy="12.5" r="1.7" />
        <circle cx="12.8" cy="12.5" r="1.7" />
        <path d="M8 4.9v3M8 7.9 4.2 11.2M8 7.9l3.8 3.3" />
      </svg>
    )
  }
  if (key.includes('address') || key.includes('vip') || key.includes('pool')) {
    return (
      <svg className={styles.categoryIcon} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M8 14s4.5-4 4.5-7.4a4.5 4.5 0 1 0-9 0C3.5 10 8 14 8 14Z" />
        <circle cx="8" cy="6.5" r="1.5" />
      </svg>
    )
  }
  if (key.includes('service') || key.includes('schedule') || key.includes('port')) {
    return (
      <svg className={styles.categoryIcon} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="8" cy="8" r="5.5" />
        <path d="M8 4.8V8l2.2 1.6" />
      </svg>
    )
  }
  if (key.includes('security') || key.includes('profile') || key.includes('policy') || key.includes('policies')) {
    return (
      <svg className={styles.categoryIcon} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M8 2.2 3 4.2v3.7c0 3 2.1 5 5 5.9 2.9-.9 5-2.9 5-5.9V4.2L8 2.2Z" />
      </svg>
    )
  }
  if (key.includes('used') || key.includes('incoming')) {
    return (
      <svg className={styles.categoryIcon} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M12 4 4 12M4 6.5V12h5.5" />
      </svg>
    )
  }
  return (
    <svg className={styles.categoryIcon} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="2.5" y="3" width="11" height="10" rx="1.5" />
      <path d="M5.5 6.5h5M5.5 9.5h3.5" />
    </svg>
  )
}

function ChevronDown() {
  return (
    <svg className={styles.categoryChevron} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="m4 6 4 4 4-4" />
    </svg>
  )
}

function ChevronRight() {
  return (
    <svg className={styles.rowChevron} viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="m6 4 4 4-4 4" />
    </svg>
  )
}

function isReviewStatus(status?: string): boolean {
  return Boolean(status && relationshipStatusTone(status) === 'review')
}

function findingMeta(detail: string): string {
  return /runtime|dynamic|pppoe|verif/i.test(detail)
    ? 'Configuration review · Runtime verification required'
    : 'Configuration review'
}

export function RelationshipViewer({ model, navigate, serverPage, initialGroup = 0, expanded = false, headerSlot, headerSlotLabel = 'NAT configuration' }: Props) {
  const baseId = useId()
  const [query, setQuery] = useState('')
  const [reviewOnly, setReviewOnly] = useState(false)
  const [groupLabel, setGroupLabel] = useState(() => model.groups[initialGroup]?.label ?? model.groups[0]?.label)
  const [limits, setLimits] = useState<Record<string, number>>({})
  const [activeNav, setActiveNav] = useState<string>('overview')

  const groups = useMemo(() => model.groups.filter(g => (g.total ?? g.nodes.length) > 0 || g.nodes.length > 0), [model.groups])
  const selected = groups.find(g => g.label === groupLabel) ?? groups[0]
  const groupTotal = relationshipPageTotal(selected, selected?.nodes.length ?? 0)
  const q = query.trim().toLowerCase()
  const paged = !!serverPage && (serverPage.offset > 0 || groups.some(g => (g.total ?? g.nodes.length) > 50 || (g.total ?? g.nodes.length) > g.nodes.length))

  const classified = useMemo(() => groups.map(group => ({ group, meta: classifyRelationshipGroup(group.label) })), [groups])
  const referenceGroups = classified.filter(item => item.meta.direction !== 'findings')
  const findingGroups = classified.filter(item => item.meta.direction === 'findings')
  const totalReferences = referenceGroups.reduce((sum, item) => sum + (item.group.total ?? item.group.nodes.length), 0)
  const totalFindings = findingGroups.reduce((sum, item) => sum + (item.group.total ?? item.group.nodes.length), 0)
  const hasReviewNodes = referenceGroups.some(item => item.group.nodes.some(node => isReviewStatus(node.status)))
  const showSummary = !paged && !serverPage && (totalReferences > 0 || totalFindings > 0)

  const matchNode = (group: RelationshipGroup, node: RelationshipNode) => {
    if (reviewOnly && !isReviewStatus(node.status)) return false
    if (!q) return true
    return [
      node.label,
      node.detail,
      node.status ? relationshipStatusLabel(node.status) : '',
      node.evidence?.field ?? '',
      node.evidence?.field ? semanticRoleLabel(node.evidence.field) : '',
      group.label,
      relationLabels[group.relation],
    ].some(value => value.toLowerCase().includes(q))
  }

  const displayed = (paged ? (selected ? [{ group: selected, meta: classifyRelationshipGroup(selected.label) }] : []) : referenceGroups).map(item => ({
    ...item,
    matches: item.group.nodes.filter(node => matchNode(item.group, node)),
  }))
  const searchable = (paged && groupTotal > PAGE_SIZE) || groups.reduce((sum, g) => sum + g.nodes.length, 0) > PAGE_SIZE

  const visibleStatus = (node: RelationshipNode) => (
    node.status && !(node.status.toLowerCase() === 'resolved' && node.target && navigate) ? node.status : undefined
  )

  const renderNodeRow = (node: RelationshipNode, key: number | string, opts: { showDetail: boolean; showStatus: boolean; groupLabel: string; omitFieldLine?: boolean }) => {
    const status = visibleStatus(node)
    const clickable = Boolean(node.target && navigate)
    return (
      <li key={key} className={styles.listRow}>
        <div className={styles.listText}>
          {clickable
            ? <button type="button" className="text-button" onClick={() => { if (node.target && navigate) navigate(node.target.id, node.target.section) }}>{node.label}</button>
            : <strong>{node.label}</strong>}
          {opts.showDetail && node.detail && <small>{node.detail}</small>}
          {!opts.omitFieldLine && node.evidence && !node.detail.toLowerCase().includes(node.evidence.field.replaceAll('_', ' ').toLowerCase()) && !node.detail.toLowerCase().includes(node.evidence.field.toLowerCase()) && (
            <small>{semanticRoleLabel(node.evidence.field)}</small>
          )}
          {!opts.omitFieldLine && node.evidence && !/^(Used by|Used indirectly by|References to)/.test(opts.groupLabel) && (
            <small>{node.evidence.direction === 'incoming' ? 'Incoming reference' : 'Outgoing reference'}</small>
          )}
        </div>
        {opts.showStatus && status
          ? <span className={styles.status} data-tone={relationshipStatusTone(status)}>{relationshipStatusLabel(status)}</span>
          : clickable ? <ChevronRight /> : null}
      </li>
    )
  }

  const renderGroupContent = (group: RelationshipGroup, matches: RelationshipNode[]) => {
    if (!matches.length) {
      return <p className={styles.note}>{q || reviewOnly ? 'No matching relationships on this page.' : group.empty || 'No evidence reported on this page.'}</p>
    }
    const limit = serverPage ? matches.length : limits[group.label] ?? PAGE_SIZE
    const sliced = matches.slice(0, limit)
    const allHaveField = sliced.length > 0 && sliced.every(n => Boolean(n.evidence?.field))

    if (allHaveField) {
      const buckets = new Map<string, RelationshipNode[]>()
      for (const node of sliced) {
        const field = node.evidence!.field
        const list = buckets.get(field)
        if (list) list.push(node)
        else buckets.set(field, [node])
      }
      return (
        <>
          {[...buckets.entries()].map(([field, items]) => (
            <div key={field} className={styles.roleGroup}>
              <p className={styles.roleLabel} title={`Configuration key: ${field}`}>{semanticRoleLabel(field, items.length)}</p>
              <ul className={styles.nodes}>
                {items.map((node, i) => renderNodeRow(node, `${field}-${i}`, { showDetail: false, showStatus: true, groupLabel: group.label, omitFieldLine: true }))}
              </ul>
            </div>
          ))}
          {!serverPage && matches.length > limit && (
            <button type="button" className="text-button" onClick={() => setLimits(previous => ({ ...previous, [group.label]: limit + PAGE_SIZE }))}>
              Show {Math.min(PAGE_SIZE, matches.length - limit)} more ({limit} of {matches.length})
            </button>
          )}
        </>
      )
    }

    const sharedDetail = group.nodes.length > 1 && group.nodes[0]?.detail && group.nodes.every(n => n.detail === group.nodes[0].detail) ? group.nodes[0].detail : ''
    const sharedStatus = group.nodes.length > 1 && visibleStatus(group.nodes[0]) && group.nodes.every(n => visibleStatus(n) === visibleStatus(group.nodes[0])) ? visibleStatus(group.nodes[0]) : undefined

    return (
      <>
        {sharedStatus && <p className={styles.relation}>{relationshipStatusLabel(sharedStatus)}</p>}
        {sharedDetail && <p className={styles.note}>{sharedDetail}</p>}
        <ul className={styles.nodes}>
          {sliced.map((node, i) => renderNodeRow(node, i, { showDetail: !sharedDetail, showStatus: !sharedStatus, groupLabel: group.label }))}
        </ul>
        {!serverPage && matches.length > limit && (
          <button type="button" className="text-button" onClick={() => setLimits(previous => ({ ...previous, [group.label]: limit + PAGE_SIZE }))}>
            Show {Math.min(PAGE_SIZE, matches.length - limit)} more ({limit} of {matches.length})
          </button>
        )}
      </>
    )
  }

  const sectionDomId = (suffix: string) => `${baseId}-${suffix.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`
  const jumpTo = (key: string, domId: string) => {
    setActiveNav(key)
    const target = document.getElementById(domId)
    if (!target) return
    const details = target.querySelector('details')
    if (details && !details.open) details.open = true
    const reduce = typeof window !== 'undefined' && window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    target.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' })
  }

  const directionBuckets: Array<{ key: 'outgoing' | 'incoming' | 'none'; heading: string; items: typeof displayed }> = [
    { key: 'outgoing' as const, heading: 'Outgoing references', items: displayed.filter(item => item.meta.direction === 'outgoing' && ((!(q || reviewOnly) || paged) || item.matches.length > 0)) },
    { key: 'incoming' as const, heading: 'Incoming references', items: displayed.filter(item => item.meta.direction === 'incoming' && ((!(q || reviewOnly) || paged) || item.matches.length > 0)) },
    { key: 'none' as const, heading: '', items: displayed.filter(item => item.meta.direction === 'none' && ((!(q || reviewOnly) || paged) || item.matches.length > 0)) },
  ].filter(bucket => bucket.items.length > 0)

  const showNav = expanded && !paged && (referenceGroups.length > 0 || Boolean(headerSlot) || findingGroups.length > 0)

  const bodyContent = (
    <div className={styles.main}>
      {showSummary && (
        <div id={sectionDomId('overview')} className={styles.summaryRow}>
          <div className={styles.metric}>
            <span className={styles.metricValue}>{totalReferences}</span>
            <span className={styles.metricLabel}>{totalReferences === 1 ? 'Reference' : 'References'}</span>
          </div>
          {totalFindings > 0 && (
            <div className={styles.metric}>
              <span className={styles.metricValue}>{totalFindings}</span>
              <span className={styles.metricLabel}>{totalFindings === 1 ? 'Review finding' : 'Review findings'}</span>
            </div>
          )}
        </div>
      )}

      {headerSlot && (
        <div id={sectionDomId('header')}>{headerSlot}</div>
      )}

      {serverPage && paged && groups.length > 1 && (
        <label className={styles.filter}>Relationship
          <select value={selected?.label ?? ''} onChange={e => {
            setGroupLabel(e.target.value); setQuery(''); setReviewOnly(false); setLimits({})
            if (serverPage.offset) serverPage.change(0)
          }}>
            {groups.map(g => <option key={g.label} value={g.label}>{g.label} ({g.total ?? g.nodes.length})</option>)}
          </select>
        </label>
      )}

      {searchable && (
        <div className={styles.controls}>
          <input
            className={styles.search}
            type="search"
            aria-label={serverPage ? 'Find references on this page' : 'Find relationships'}
            placeholder={serverPage ? 'Find on this page…' : 'Find related configuration…'}
            value={query}
            onChange={e => { setQuery(e.target.value); setLimits({}) }}
          />
          {hasReviewNodes && !paged && (
            <button
              type="button"
              className={styles.reviewToggle}
              aria-pressed={reviewOnly}
              onClick={() => { setReviewOnly(v => !v); setLimits({}) }}
            >
              Unresolved only
            </button>
          )}
        </div>
      )}

      {serverPage?.loading ? (
        <p role="status">Loading reference occurrences…</p>
      ) : !groups.length ? (
        <p className={styles.note} role="status">No relationship evidence reported. Coverage may be incomplete.</p>
      ) : (
        <>
          {directionBuckets.map(bucket => (
            <div key={bucket.key} className={styles.directionSection}>
              {bucket.heading && (
                <h3 className={styles.directionHeading}>
                  <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                    {bucket.key === 'outgoing'
                      ? <path d="M4.5 11.5 11.5 4.5M6.5 4.5h5v5" />
                      : <path d="M11.5 4.5 4.5 11.5M4.5 6.5v5h5" />}
                  </svg>
                  {bucket.heading}
                </h3>
              )}
              {bucket.items.map(({ group, meta, matches }) => {
                const count = group.total ?? group.nodes.length
                const domId = sectionDomId(group.label)
                return (
                  <section id={domId} className={styles.category} key={group.label} aria-label={group.label}>
                    <details className={styles.categoryDetails} open>
                      <summary className={styles.categorySummary}>
                        <CategoryIcon title={meta.title} />
                        <span className={styles.categoryTitle}>{meta.title}</span>
                        <span className={styles.categoryCount}>{count}</span>
                        <ChevronDown />
                      </summary>
                      <div className={styles.categoryBody}>
                        {renderGroupContent(group, matches)}
                      </div>
                    </details>
                  </section>
                )
              })}
            </div>
          ))}

          {!paged && (q || reviewOnly) && !directionBuckets.length && (
            <p role="status" className={styles.note}>No matching relationships.</p>
          )}

          {!paged && findingGroups.length > 0 && (
            <section id={sectionDomId('findings')} className={styles.findingsSection} aria-label="Configuration findings">
              <h3 className={styles.findingsHeading}>
                <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M8 2.4 14 13H2L8 2.4Z" />
                  <path d="M8 6.4v3M8 11.2h.01" />
                </svg>
                <span>Configuration findings</span>
                <span className={styles.categoryCount}>{totalFindings}</span>
              </h3>
              {findingGroups.flatMap(({ group }) => group.nodes).map((node, index) => (
                <article key={index} className={styles.findingCard}>
                  <p className={styles.findingTitle}>{node.label === 'Review finding' ? 'Configuration review finding' : node.label}</p>
                  {node.detail && <p className={styles.findingBody}>{node.detail}</p>}
                  <p className={styles.findingMeta}>{findingMeta(node.detail)}</p>
                </article>
              ))}
            </section>
          )}
        </>
      )}

      {serverPage && (serverPage.offset > 0 || groupTotal > 50) && (
        <div className={styles.pager} aria-label="Reference occurrence pagination">
          <button type="button" className="secondary-button button-compact" disabled={serverPage.loading || !serverPage.offset} onClick={() => serverPage.change(Math.max(0, serverPage.offset - 50))}>Previous</button>
          <small aria-live="polite">{Math.min(serverPage.offset + 1, groupTotal)}–{Math.min(serverPage.offset + 50, groupTotal)} of {groupTotal}</small>
          <button type="button" className="secondary-button button-compact" disabled={serverPage.loading || serverPage.offset + 50 >= groupTotal} onClick={() => serverPage.change(serverPage.offset + 50)}>Next</button>
        </div>
      )}

      {model.note && (
        <p className={styles.footerNote}>
          <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <circle cx="8" cy="8" r="6" />
            <path d="M8 7.2v3.6M8 5h.01" />
          </svg>
          <span>{model.note}</span>
        </p>
      )}
    </div>
  )

  return (
    <section className={styles.viewer} aria-label="Configuration relationships">
      <div className={styles.layout} data-expanded={showNav ? 'true' : undefined}>
        {showNav && (
          <nav className={styles.sideNav} aria-label="Relationship sections">
            {showSummary && (
              <button type="button" className={styles.navItem} aria-current={activeNav === 'overview' ? 'location' : undefined} onClick={() => jumpTo('overview', sectionDomId('overview'))}>
                <span>Overview</span>
              </button>
            )}
            {headerSlot && (
              <button type="button" className={styles.navItem} aria-current={activeNav === 'header' ? 'location' : undefined} onClick={() => jumpTo('header', sectionDomId('header'))}>
                <span>{headerSlotLabel}</span>
              </button>
            )}
            {referenceGroups.map(({ group, meta }) => (
              <button
                key={group.label}
                type="button"
                className={styles.navItem}
                aria-current={activeNav === group.label ? 'location' : undefined}
                onClick={() => jumpTo(group.label, sectionDomId(group.label))}
              >
                <span>{meta.title}</span>
                <span className={styles.navCount}>{group.total ?? group.nodes.length}</span>
              </button>
            ))}
            {findingGroups.length > 0 && (
              <button type="button" className={styles.navItem} aria-current={activeNav === 'findings' ? 'location' : undefined} onClick={() => jumpTo('findings', sectionDomId('findings'))}>
                <span>Findings</span>
                <span className={styles.navCount}>{totalFindings}</span>
              </button>
            )}
          </nav>
        )}
        {bodyContent}
      </div>
    </section>
  )
}
