import { useMemo, useState } from 'react'
import { Badge } from '../../../components/common/Badge'
import type { ConversionItem, ConversionItemStatus } from '../types'
import styles from '../ConversionWorkspace.module.css'

const STATUS_LABELS: Record<ConversionItemStatus, string> = {
  converted: 'Converted',
  needs_input: 'Needs input',
  blocked: 'Blocked',
  excluded: 'Excluded within supported scope',
}

interface Props {
  items: ConversionItem[]
}

export function ConversionResults({ items }: Props) {
  const [filter, setFilter] = useState<'all' | ConversionItemStatus>('all')
  const [query, setQuery] = useState('')

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return items.filter((item) => {
      if (filter !== 'all' && item.status !== filter) return false
      if (!q) return true
      return (
        item.source_name.toLowerCase().includes(q) ||
        item.target_name.toLowerCase().includes(q) ||
        item.family.toLowerCase().includes(q) ||
        (item.reason ?? '').toLowerCase().includes(q)
      )
    })
  }, [items, filter, query])

  return (
    <div className={styles.sectionStack}>
      <div className={styles.filterRow}>
        <input
          className={styles.input}
          type="search"
          placeholder="Search converted items…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <select
          className={styles.select}
          value={filter}
          onChange={(e) => setFilter(e.target.value as 'all' | ConversionItemStatus)}
        >
          <option value="all">All statuses ({items.length})</option>
          {(Object.keys(STATUS_LABELS) as ConversionItemStatus[]).map((st) => (
            <option key={st} value={st}>
              {STATUS_LABELS[st]}
            </option>
          ))}
        </select>
      </div>

      {filtered.length === 0 ? (
        <p className={styles.muted}>No conversion items match the current filter.</p>
      ) : (
        <div className={styles.tableWrap}>
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Family</th>
                <th>Source</th>
                <th>Target</th>
                <th>Status</th>
                <th>Notes</th>
              </tr>
            </thead>
            <tbody>
              {filtered.slice(0, 500).map((item) => (
                <tr key={item.key}>
                  <td>{item.family}</td>
                  <td>{item.source_name}</td>
                  <td>{item.target_name || '—'}</td>
                  <td>
                    <Badge>{STATUS_LABELS[item.status]}</Badge>
                  </td>
                  <td>{item.reason || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
