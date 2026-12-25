import { ADDRESS_KIND_LABELS, addressKind, type ObjectRow } from './objectTypes'
import { TabBar } from '../../../components/templates/TabBar'
import styles from './ObjectExplorer.module.css'

export function ObjectFilterBar({ rows, selectedKinds, onSelectedKindsChange }: {
  rows: ObjectRow[]
  selectedKinds: string[]
  onSelectedKindsChange: (kinds: string[]) => void
}) {
  const counts = new Map<string, number>()
  for (const row of rows) {
    const kind = addressKind(row)
    counts.set(kind, (counts.get(kind) ?? 0) + 1)
  }
  const kinds = Object.keys(ADDRESS_KIND_LABELS).filter((kind) => (counts.get(kind) ?? 0) > 0)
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
        { id: '__all__', label: `All (${rows.length.toLocaleString()})` },
        ...kinds.map((kind) => ({
          id: kind,
          label: `${ADDRESS_KIND_LABELS[kind]} (${(counts.get(kind) ?? 0).toLocaleString()})`,
        })),
      ]}
    />
  </section>
}
