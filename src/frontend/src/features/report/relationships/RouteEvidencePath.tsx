import type { RoutePathStep } from './routeModel'
import styles from './RouteEvidencePath.module.css'

export function RouteEvidencePath({ steps, label = 'Configured route relationships' }: { steps: RoutePathStep[]; label?: string }) {
  return <section aria-label={label} className={styles.routeSummary}>
    <h4>{label}</h4>
    <ol className={styles.routePath}>
      {steps.map((step, i) => <li key={step.label + i}><small>{step.label}</small><strong>{step.value}</strong></li>)}
    </ol>
    <p className={styles.note}>Configuration summary, not a verified forwarding path.</p>
  </section>
}
