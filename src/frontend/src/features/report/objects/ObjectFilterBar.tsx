import { ADDRESS_KIND_LABELS, addressKind, hasLegacyAddressSemantics, type ObjectRow } from './objectTypes'
import { TabBar } from '../../../components/templates/TabBar'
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
    <TabBar
      compact
      selectionMode="filter"
      ariaLabel="Address types"
      activeId=""
      activeIds={selectedKinds.length ? selectedKinds : ['__all__']}
      onChange={(id) => (id === '__all__' ? onSelectedKindsChange([]) : toggle(id))}
      tabs={[
        { id: '__all__', label: `All (${totalCount.toLocaleString()})` },
        ...kinds.map((kind) => ({
          id: kind,
          label: `${ADDRESS_KIND_LABELS[kind]} (${(counts.get(kind) ?? 0).toLocaleString()})`,
        })),
      ]}
    />
    {hasLegacyRows && <div className={styles.filterSummary}>Some rows use legacy type classification.</div>}
    {rows.length < totalCount && <div className={styles.filterSummary}>{rows.length.toLocaleString()} of {totalCount.toLocaleString()} addresses loaded.</div>}
  </section>
}
