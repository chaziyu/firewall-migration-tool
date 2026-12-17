import { useMemo, useState } from 'react'
import type { UnifiedResultItem } from '../adapters/contracts'
import styles from '../UnifiedMigrationWorkflow.module.css'

const PAGE_SIZE = 50
export function MigrationPlanReview({ items, reviewCurrent }: { items: UnifiedResultItem[]; reviewCurrent: boolean }) {
  const [query, setQuery] = useState('')
  const [onlyExcluded, setOnlyExcluded] = useState(false)
  const [page, setPage] = useState(0)
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return items.filter((item) => (!onlyExcluded || !['CREATE', 'CONFIGURE', 'REUSE', 'READY'].includes(item.disposition))
      && (!q || [item.category, item.sourceName, item.targetName, item.scope, item.disposition, item.detail].some((v) => v?.toLowerCase().includes(q))))
  }, [items, query, onlyExcluded])
  const currentPage = Math.min(page, Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1))
  return (
    <section className={styles.card} aria-label="Prepared migration review">
      <h4 className={styles.cardTitle}>Review candidate operations</h4>
      <p className={styles.muted}>{reviewCurrent ? 'Approval generates offline artifacts only. Verify policies, NAT, routing and VPN behavior before applying.' : 'Mappings changed. Validate them to refresh this candidate before approval.'}</p>
      <details>
        <summary>Inspect planned items ({items.length})</summary>
        <div className={styles.toolbar}>
          <input type="search" className={styles.searchInput} aria-label="Filter planned items" placeholder="Filter planned items…" value={query} onChange={(e) => { setQuery(e.target.value); setPage(0) }} />
          <label><input type="checkbox" checked={onlyExcluded} onChange={(e) => { setOnlyExcluded(e.target.checked); setPage(0) }} /> Blocked / manual only</label>
        </div>
        <div className={styles.tableScroll}>
          <table className={styles.scopeTable}>
            <thead><tr><th>Category</th><th>Source</th><th>Target</th><th>Disposition</th><th>Details</th></tr></thead>
            <tbody>{filtered.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE).map((item, index) => (
              <tr key={currentPage * PAGE_SIZE + index}>
                <td>{item.category}</td><td>{item.sourceName}{item.scope ? ` (${item.scope})` : ''}</td>
                <td>{item.targetName}</td><td>{item.disposition}</td><td>{item.detail || '—'}{item.attributes && <details><summary>Settings / dependencies</summary><pre style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{JSON.stringify(item.attributes, null, 2)}</pre></details>}</td>
              </tr>
            ))}</tbody>
          </table>
        </div>
        <div className={styles.footerRow}>
          <span>{filtered.length ? currentPage * PAGE_SIZE + 1 : 0}–{Math.min(filtered.length, (currentPage + 1) * PAGE_SIZE)} of {filtered.length}</span>
          <button type="button" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</button>
          <button type="button" disabled={(currentPage + 1) * PAGE_SIZE >= filtered.length} onClick={() => setPage(currentPage + 1)}>Next</button>
        </div>
      </details>
    </section>
  )
}
