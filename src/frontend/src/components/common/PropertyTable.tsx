import type { ReactNode } from 'react'
import styles from './PropertyTable.module.css'

export type PropertyTableItem = {
  key?: string
  label: string
  value: ReactNode
  mono?: boolean
  wide?: boolean
}

/** Read-only properties; unlike DataTable, this uses natural document flow. */
export function PropertyTable({ items, columns = 'auto', className = '' }: {
  items: PropertyTableItem[]
  columns?: 'auto' | 'single'
  className?: string
}) {
  const layout = items.reduce<{ column: number; rows: Array<{ item: PropertyTableItem; full: boolean }> }>(
    (acc, item, index) => {
      const full = Boolean(item.wide || (acc.column === 0 && (index === items.length - 1 || items[index + 1]?.wide)))
      acc.rows.push({ item, full })
      acc.column = full ? 0 : 1 - acc.column
      return acc
    },
    { column: 0, rows: [] },
  ).rows
  return (
    <div className={[styles.container, className].filter(Boolean).join(' ')}>
      <dl className={styles.table} data-property-table="" data-property-columns={columns}>
        {layout.map(({ item, full }) => {
          const rowClass = [styles.row, full && styles.full, item.wide && styles.wide].filter(Boolean).join(' ')
          return (
            <div key={item.key ?? item.label} className={rowClass}>
              <dt>{item.label}</dt>
              <dd data-property-value="" className={item.mono ? styles.mono : undefined}><div className={styles.value}>{item.value}</div></dd>
            </div>
          )
        })}
      </dl>
    </div>
  )
}

;(PropertyTable as { __reportExpandable?: boolean }).__reportExpandable = true
