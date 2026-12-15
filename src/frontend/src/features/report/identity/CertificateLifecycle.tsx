import type { SubtypeFilter } from '../presentation/sectionGrouping'
import styles from './Identity.module.css'

export function CertificateLifecycle({ options, value, onChange }: {
  options: SubtypeFilter[]
  value: string
  onChange: (value: string) => void
}) {
  return <section className={styles.lifecycle} aria-label="Certificate date validity">
    <dl className={styles.statusCounts}>
      {options.filter(option => option.id !== 'all').map(option => <div className="fw-card" key={option.id}>
        <dt>{option.label}</dt><dd>{option.count.toLocaleString()}</dd>
      </div>)}
    </dl>
    <label className={styles.statusFilter}>
      <span>Certificate status</span>
      <select value={value} onChange={event => onChange(event.target.value)}>
        {options.map(option => <option key={option.id} value={option.id}>{option.label}</option>)}
      </select>
    </label>
  </section>
}
