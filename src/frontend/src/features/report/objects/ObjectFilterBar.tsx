import { ADDRESS_KIND_LABELS, addressKind, hasLegacyAddressSemantics, type ObjectRow } from './objectTypes'
import { ScrollableStrip } from '../../../components/common/ScrollableStrip'
import styles from './ObjectExplorer.module.css'

export function ObjectFilterBar({ rows, selectedKinds, onSelectedKindsChange, totalCount }: {
  rows: ObjectRow[]
  selectedKinds: string[]
  onSelectedKindsChange: (kinds: string[]) => void
  totalCount: number
}) {
  const counts = new Map<string, number>()
  for (const row of rows) {
    const kind = addressKind(row)
    counts.set(kind, (counts.get(kind) ?? 0) + 1)
  }
  const kinds = Object.keys(ADDRESS_KIND_LABELS).filter((kind) => (counts.get(kind) ?? 0) > 0)
  const hasLegacyRows = rows.some(hasLegacyAddressSemantics)
  const toggle = (kind: string) => onSelectedKindsChange(
    selectedKinds.includes(kind) ? selectedKinds.filter((item) => item !== kind) : [...selectedKinds, kind],
  )

  return <section className={styles.filters} aria-label="Address filters">
    <ScrollableStrip activeKey={selectedKinds.join(",")} className="fw-subtablist" role="group" aria-label="Address types">
      <button type="button" className={`fw-subtab-btn${!selectedKinds.length ? ' active' : ''}`} aria-pressed={!selectedKinds.length} onClick={() => onSelectedKindsChange([])}>
        All <span>({totalCount.toLocaleString()})</span>
      </button>
      {kinds.map((kind) => <button
        key={kind}
        type="button"
        className={`fw-subtab-btn${selectedKinds.includes(kind) ? ' active' : ''}`}
        aria-pressed={selectedKinds.includes(kind)}
        onClick={() => toggle(kind)}
      >
        {ADDRESS_KIND_LABELS[kind]} <span>({(counts.get(kind) ?? 0).toLocaleString()})</span>
      </button>)}
    </ScrollableStrip>
    {hasLegacyRows && <div className={styles.filterSummary}>Some rows use legacy type classification.</div>}
    {rows.length < totalCount && <div className={styles.filterSummary}>{rows.length.toLocaleString()} of {totalCount.toLocaleString()} addresses loaded.</div>}
  </section>
}
