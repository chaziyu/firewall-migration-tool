import styles from './MetricGrid.module.css'

export type MetricTone = 'default' | 'info' | 'allow' | 'warn' | 'deny'

export type MetricItem = {
  id: string
  label: string
  value: string | number
  subtitle?: string
  tone?: MetricTone
  onClick?: () => void
}

export type MetricGridProps = {
  items: MetricItem[]
  columns?: 2 | 3 | 4 | 'auto'
  className?: string
}

const TONE_CLASS: Record<MetricTone, string> = {
  default: '',
  info: styles.toneInfo,
  allow: styles.toneAllow,
  warn: styles.toneWarn,
  deny: styles.toneDeny,
}

export function MetricGrid({
  items,
  columns = 'auto',
  className = '',
}: MetricGridProps) {
  if (!items.length) return null

  const colsClass =
    columns === 2
      ? styles.cols2
      : columns === 3
        ? styles.cols3
        : columns === 4
          ? styles.cols4
          : ''

  return (
    <div className={[styles.grid, colsClass, className].filter(Boolean).join(' ')}>
      {items.map((item) => {
        const toneClass = item.tone ? TONE_CLASS[item.tone] : ''
        const cardClass = [styles.card, item.onClick ? styles.interactive : '', toneClass]
          .filter(Boolean)
          .join(' ')

        const content = (
          <>
            <span className={styles.label}>{item.label}</span>
            <span className={styles.value}>{item.value}</span>
            {item.subtitle && <span className={styles.subtitle}>{item.subtitle}</span>}
          </>
        )

        if (item.onClick) {
          return (
            <button key={item.id} type="button" className={cardClass} onClick={item.onClick}>
              {content}
            </button>
          )
        }

        return (
          <div key={item.id} className={cardClass}>
            {content}
          </div>
        )
      })}
    </div>
  )
}
