import type { SubtypeFilter } from '../presentation/sectionGrouping'
import { TabBar } from '../../../components/templates/TabBar'
import styles from './Identity.module.css'

export function CertificateLifecycle({ options, value, onChange }: {
  options: SubtypeFilter[]
  value: string
  onChange: (value: string) => void
}) {
  return <section className={styles.lifecycle} aria-label="Certificate date validity">
    <TabBar
      compact
      selectionMode="filter"
      ariaLabel="Certificate status"
      activeId={value}
      onChange={onChange}
      tabs={options.map(option => ({
        id: option.id,
        label: `${option.label} (${option.count.toLocaleString()})`,
      }))}
    />
  </section>
}
