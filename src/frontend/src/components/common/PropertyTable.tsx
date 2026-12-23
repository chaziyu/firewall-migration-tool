import type { ReactNode } from 'react'
import './PropertyTable.css'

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
    <div className={['fw-property-table-container', className].filter(Boolean).join(' ')}>
      <dl className="fw-property-table" data-property-columns={columns}>
        {layout.map(({ item, full }) => {
          const rowClass = ['fw-property-row', full && 'fw-property-row-full', item.wide && 'fw-property-row-wide'].filter(Boolean).join(' ')
          return (
            <div key={item.key ?? item.label} className={rowClass}>
              <dt>{item.label}</dt>
              <dd className={item.mono ? 'fw-cell-mono' : undefined}><div className="fw-property-value">{item.value}</div></dd>
            </div>
          )
        })}
      </dl>
    </div>
  )
}

;(PropertyTable as { __reportExpandable?: boolean }).__reportExpandable = true
