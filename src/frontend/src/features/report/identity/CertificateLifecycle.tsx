import type { SubtypeFilter } from '../presentation/sectionGrouping'
import { ScrollableStrip } from '../../../components/common/ScrollableStrip'
import styles from './Identity.module.css'

export function CertificateLifecycle({ options, value, onChange }: {
  options: SubtypeFilter[]
  value: string
  onChange: (value: string) => void
}) {
  return <section className={styles.lifecycle} aria-label="Certificate date validity">
    <ScrollableStrip activeKey={value} className="fw-subtablist" role="group" aria-label="Certificate status">
      {options.map(option => <button type="button" key={option.id}
        className={`fw-subtab-btn${value === option.id ? ' active' : ''}`}
        aria-pressed={value === option.id} onClick={() => onChange(option.id)}>
        {option.label} ({option.count.toLocaleString()})
      </button>)}
    </ScrollableStrip>
  </section>
}
