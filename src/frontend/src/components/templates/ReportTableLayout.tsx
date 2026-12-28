import type { ReactNode } from 'react'
import styles from './ReportTableLayout.module.css'

export type ReportTableLayoutProps = {
  categories?: ReactNode
  children: ReactNode
  className?: string
  /** The existing inventory owns its result and inspector siblings. */
  controlsOnly?: boolean
}

/** Canonical report stack: category row, toolbar, result and footer in natural order. */
export function ReportTableLayout({ categories, children, className = '', controlsOnly = false }: ReportTableLayoutProps) {
  return <div className={[styles.layout, controlsOnly ? styles.controlsOnly : '', className].filter(Boolean).join(' ')}
    data-report-table-layout={controlsOnly ? 'controls' : 'full'}>
    {categories && <div className={styles.categories} data-report-categories="true">{categories}</div>}
    {children}
  </div>
}

;(ReportTableLayout as { __reportExpandable?: boolean }).__reportExpandable = true
